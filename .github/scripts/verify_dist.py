"""Record or verify SHA-256 digests of the release distributions in dist/.

    python verify_dist.py record dist   # after the single build
    python verify_dist.py verify dist   # before testing and before publishing

`record` requires exactly one wheel and one sdist and writes dist/SHA256SUMS.
`verify` fails if any file is missing, altered, or unlisted, so the files that
are tested are byte-for-byte the files that are published. It prints the
verified file paths, one per line, for the caller to use.
Both commands compare the package with the checkout that holds this script.
The wheel must include every file in the checkout folder that wheel admission allows.
Run them from the commit that built dist/.
"""
import base64
from bisect import insort
from contextlib import ExitStack
import io
import hashlib
import json
import os
from email.parser import BytesParser
from pathlib import PurePosixPath
import re
import stat
import sys
import tarfile
from typing import NamedTuple, Optional
import unicodedata
import zipfile
import zlib

try:
    from lzma import LZMAError
except ImportError:
    LZMAError = RuntimeError  # zipfile refuses the unavailable codec.

WHEEL_READ_ERRORS = (OSError, EOFError, zipfile.BadZipFile, zlib.error, LZMAError,
                     RuntimeError, ValueError, OverflowError)
SUMS = "SHA256SUMS"
PACKAGES = {"aegis_core", "aegis_cli", "aegis_mcp", "aegis_sdk"}
TEMPLATE_PREFIX = "aegis_core/ast/drivers/templates/"
# Native JS/TS and Rust ship as Python modules; only Go needs packaged assets.
TEMPLATES = {TEMPLATE_PREFIX + name for name in (
    "__init__.py", "go_ast.go", "go.mod")}
ASSETS = {"aegis_sdk/py.typed", "aegis_core/benchmark_corpus/corpus.json",
          "aegis_core/benchmark_corpus/ast.json", "aegis_core/manager_starter.json"}
ASSETS.update("aegis_core/_data/rules/" + name for name in (
    "__init__.py", "META.md", "cost-optimization.md", "destructive-ops.md", "no-eval.md",
    "providence.md", "subagent-delegation.md", ".oracles/architectural-tenets.md",
    ".oracles/atomic-workstream-protocol.md", ".oracles/documentation.md", ".oracles/feature-specs.md",
    ".oracles/git-workflow.md", ".oracles/polyglot-standards.md", ".oracles/tdd-protocol.md",
    ".oracles/testing.md"))
ASSETS.add("aegis_core/_data/skills/__init__.py")
ASSETS.update("aegis_core/_data/skills/" + name + "/SKILL.md" for name in (
    "adaptive-reviewer", "domain-researcher", "genesis", "governance-auditor", "incident-debug",
    "performance-audit", "post-mortem", "readme-writer", "refactoring-pilot", "security-audit",
    "session-monitor", "session-preflight", "spec-synthesizer", "staff-review", "visual-analyst"))
ASAL_ID = "LicenseRef-Aegis-Source-Available-1.0"
LICENSE_EXPRESSION = f"Apache-2.0 AND {ASAL_ID}"
# Updating NOTICE or a licence document requires a new approved sum here.
# test_verifier_licence_pins checks all six against the checkout.
LICENSE_SHA256 = {
    "LICENSE": "1f38b0b41b57fbfa15e98a2c5b8e58488a06885472bdbb4d2c62d37cbe9c5e3c",
    "NOTICE": "2cfd46b7c58c07967a76328bf613f2d82ccac552b97d0a90c19d98e65bd36684",
    "LICENSES/Apache-2.0.txt": "1f38b0b41b57fbfa15e98a2c5b8e58488a06885472bdbb4d2c62d37cbe9c5e3c",
    f"LICENSES/{ASAL_ID}.txt": "da89e3a6d8636c5fa584547d4c12c8d1c4b6b06e34623b7ddf59d3a8b271b3cf",
    "docs/licensing.md": "98fa40613e107937028951daaf89a398801312a47e3a72be0a79b1b62b46c5e2",
    "docs/CONTRIBUTOR-TERMS.md": "1975da8c5023b38d64ef02bf5b76adfe19e6e68971488db08ac2c526aba362f6",
}
LICENSE_FILES = tuple(LICENSE_SHA256)

# Measured output of setuptools 68, 79, 80 and 84. A backend change needs
# review here. test_verifier_metadata_pins checks these against pyproject.toml.
SUMMARY = "Summary: Project rules and team lanes for AI coding agents (Claude Code, Codex CLI, Antigravity): MCP server, AGENTS.md bootstrap, AST checks, pre-commit hook and CI gate"
AUTHOR = "Author: Aegis Contributors"
KEYWORDS = "Keywords: ai-coding-agents,ai-guardrails,coding-agents,guardrails,mcp,mcp-server,model-context-protocol,agents-md,claude-md,claude-code,claude-code-hooks,codex-cli,antigravity,pre-commit,git-hooks,code-review,static-analysis,ast,secret-scanning,llm-guardrails,agentic-coding,agent-teams,team-lanes,work-queue"
REQUIRES_PYTHON = "Requires-Python: >=3.9"
PROJECT_URLS = (
    "Project-URL: Homepage, https://github.com/nseney1/Aegis-Guardrails",
    "Project-URL: Documentation, https://github.com/nseney1/Aegis-Guardrails/blob/main/docs/how-it-works.md",
    "Project-URL: Changelog, https://github.com/nseney1/Aegis-Guardrails/blob/main/CHANGELOG.md",
    "Project-URL: Source, https://github.com/nseney1/Aegis-Guardrails",
    "Project-URL: Issues, https://github.com/nseney1/Aegis-Guardrails/issues",
    "Project-URL: Security, https://github.com/nseney1/Aegis-Guardrails/blob/main/SECURITY.md",
    "Project-URL: Release Notes, https://github.com/nseney1/Aegis-Guardrails/blob/main/CHANGELOG.md",
)
CLASSIFIERS = (
    "Classifier: Development Status :: 5 - Production/Stable",
    "Classifier: Intended Audience :: Developers",
    "Classifier: Programming Language :: Python :: 3",
    "Classifier: Programming Language :: Python :: 3.9",
    "Classifier: Programming Language :: Python :: 3.10",
    "Classifier: Programming Language :: Python :: 3.11",
    "Classifier: Programming Language :: Python :: 3.12",
    "Classifier: Topic :: Security",
    "Classifier: Topic :: Software Development :: Libraries :: Python Modules",
    "Classifier: Topic :: Software Development :: Quality Assurance",
    "Classifier: Topic :: Software Development :: Testing",
)
DEV_REQUIREMENTS = (
    "pytest",
    "pytest-xdist>=3.5.0",
    "ruff",
    "hypothesis>=6.100.0",
    "coverage",
    "pyyaml",
    "anyio",
    "build",
)
OLD_REQUIREMENTS = (
    "Requires-Dist: anyio ; extra == 'dev'",
    "Requires-Dist: build ; extra == 'dev'",
    "Requires-Dist: coverage ; extra == 'dev'",
    "Requires-Dist: hypothesis >=6.100.0 ; extra == 'dev'",
    "Requires-Dist: pytest ; extra == 'dev'",
    "Requires-Dist: pytest-xdist >=3.5.0 ; extra == 'dev'",
    "Requires-Dist: pyyaml ; extra == 'dev'",
    "Requires-Dist: ruff ; extra == 'dev'",
)
REQUIREMENTS = (
    'Requires-Dist: pytest; extra == "dev"',
    'Requires-Dist: pytest-xdist>=3.5.0; extra == "dev"',
    'Requires-Dist: ruff; extra == "dev"',
    'Requires-Dist: hypothesis>=6.100.0; extra == "dev"',
    'Requires-Dist: coverage; extra == "dev"',
    'Requires-Dist: pyyaml; extra == "dev"',
    'Requires-Dist: anyio; extra == "dev"',
    'Requires-Dist: build; extra == "dev"',
)
PINNED_LINES = {
    "Metadata-Version: 2.1",
    "Metadata-Version: 2.2",
    "Metadata-Version: 2.3",
    "Metadata-Version: 2.4",
    "Name: aegis-guardrails",
    SUMMARY,
    AUTHOR,
    KEYWORDS,
    REQUIRES_PYTHON,
    "Description-Content-Type: text/markdown",
    "License: " + LICENSE_EXPRESSION,
    "License-Expression: " + LICENSE_EXPRESSION,
    *("License-File: " + name for name in LICENSE_FILES),
    *PROJECT_URLS,
    *CLASSIFIERS,
    "Provides-Extra: dev",
    "Dynamic: license-file",
    *REQUIREMENTS,
    *OLD_REQUIREMENTS,
}
REPEATABLE = {"Project-URL", "Classifier", "License-File", "Requires-Dist"}
ENTRY_POINTS = (b"[console_scripts]\n"
                b"aegis = aegis_cli.cli:main\n"
                b"aegis-guardrails = aegis_mcp.server:main\n"
                b"aegis-mcp = aegis_mcp.server:main\n")
TOP_LEVEL = b"aegis_cli\naegis_core\naegis_mcp\naegis_sdk\n"
GENERATED_TEXT = {"entry_points.txt": ENTRY_POINTS, "top_level.txt": TOP_LEVEL}
WHEEL_TEXT = re.compile(
    rb"Wheel-Version: 1\.0\nGenerator: (?:bdist_wheel|setuptools) \([0-9]+(?:\.[0-9]+)*\)\n"
    rb"Root-Is-Purelib: true\nTag: py3-none-any\n\n")
EGG_INFO = "aegis_guardrails.egg-info/"
EGG_FILES = {"PKG-INFO", "requires.txt", "dependency_links.txt", "SOURCES.txt", *GENERATED_TEXT}
SOURCE_LIMIT = 4 << 20
CHECKOUT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DESCRIPTOR_WALK = (os.open in os.supports_dir_fd and os.scandir in os.supports_fd
                   and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"))
_VERSION_LINE = re.compile(
    rb'__version__ = "([0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?)"')

# Newer setuptools preserves relative paths. Older releases flatten them.
LICENSE_MEMBERS = {name: ("licenses/" + name, PurePosixPath(name).name) for name in LICENSE_FILES}
LICENSE_LEAVES = {flat.casefold() for _, flat in LICENSE_MEMBERS.values()}
DIST_INFO = {"METADATA", "WHEEL", "entry_points.txt", "top_level.txt", "RECORD"}
DIST_INFO.update(member for pair in LICENSE_MEMBERS.values() for member in pair)
FORBIDDEN_DIRS = {"node_modules", "vendor", "third_party", "__pycache__", ".git"}
FORBIDDEN_SUFFIXES = {".so", ".pyd", ".dll", ".dylib", ".wasm", ".node", ".jar",
                      ".exe", ".pyc", ".pyo"}
# These suffixes describe the templates themselves. Judge a .license
# neighbour by the name of its template.
TEAM_TEMPLATES_PREFIX = "aegis_core/team_templates/"
TEAM_TEMPLATE_SUFFIXES = {".json", ".md", ".py"}
NAME_LIMIT = 4096
ZIP_EXTRA_LIMIT = 65535
METADATA_LIMIT = 1 << 20
TEXT_LIMIT = 240
DIST_SAMPLE_LIMIT = 5
_WIN_FILE_NOT_FOUND = 2
_WIN_PATH_NOT_FOUND = 3
LINE_BREAKS = "\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029\x00"
_DIST_NAME_FORBIDDEN = re.compile("[" + re.escape(LINE_BREAKS + "/\\") + "]")
_SECRET_RE = re.compile(
    "(?i)(?<![A-Za-z0-9])"
    "(?:api[_-]?key|secret|token|password|passwd|authorization)"
    "\\s*[:=]\\s*\\S{20,}")
# One portable component grammar, sized to the real wheel and sdist: every
# measured member is ASCII from this set. An NFKC-stable letter stays so a
# composed non-ASCII letter still passes the same rule.
_PORTABLE_ASCII = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+-")
_DEVICE_STEMS = frozenset(("con", "nul", "aux", "prn"))
_DEVICE_NUMBERED = re.compile(r"com[1-9]|lpt[1-9]")
# One table. It drives the canonical-spelling refusal and the case-folded
# location match. Package roots and forbidden directories stay single
# components so they cannot drift from PACKAGES and FORBIDDEN_DIRS.
_TEMPLATE_LOCATION = TEMPLATE_PREFIX.rstrip("/")
_TEAM_TEMPLATES_LOCATION = TEAM_TEMPLATES_PREFIX.rstrip("/")
_DATA_LOCATION = "aegis_core/_data"
_PROTECTED_PREFIXES = (
    _TEMPLATE_LOCATION,
    _TEAM_TEMPLATES_LOCATION,
    _DATA_LOCATION,
) + tuple(sorted(PACKAGES)) + tuple(sorted(FORBIDDEN_DIRS))


def _fold_part(part):
    return unicodedata.normalize("NFC", part).casefold()


def _canonical_components(prefixes):
    """Every component of the one prefix table, one spelling each."""
    mapping = {}
    for prefix in prefixes:
        for part in prefix.split("/"):
            folded = _fold_part(part)
            previous = mapping.get(folded)
            if previous is not None and previous != part:
                raise RuntimeError("protected prefix component spellings disagree")
            mapping[folded] = part
    return mapping


_CANONICAL_COMPONENT = _canonical_components(_PROTECTED_PREFIXES)
# A package root is a spelling constraint, not a location that hides children.
_LOCATION_FOLDED = tuple(
    (prefix, _fold_part(prefix) + "/") for prefix in _PROTECTED_PREFIXES if "/" in prefix)


def _matched_location(folded_logical):
    """Longest multi-component protected prefix that contains logical as a child."""
    best = None
    best_len = -1
    for prefix, folded_prefix in _LOCATION_FOLDED:
        if len(folded_prefix) > best_len and folded_logical.startswith(folded_prefix):
            best = prefix
            best_len = len(folded_prefix)
    return best


def _portable_component(part, folded):
    """True when one component matches the portable allowlist."""
    if not part or part in (".", "..") or part.endswith("."):
        return False
    for char in part:
        if char in _PORTABLE_ASCII:
            continue
        if (unicodedata.category(char).startswith("L") and
                unicodedata.normalize("NFKC", char) == char):
            continue
        return False
    stem = folded.split(".", 1)[0]
    if stem in _DEVICE_STEMS or _DEVICE_NUMBERED.fullmatch(stem):
        return False
    return True


def _canonical_component(part, folded):
    """Protected prefix components compare NFC plus casefold. Only one spelling passes."""
    canonical = _CANONICAL_COMPONENT.get(folded)
    return canonical is None or part == canonical


class _Component(NamedTuple):
    spelling: str
    kind: str
    explicit: bool
    children: Optional[dict]


def _stage_components(parts, folded_parts, leaf_kind, children):
    """Decide each component once. The caller applies changes after admission."""
    changes = []
    leaf_offset = len(parts) - 1
    for offset, (part, folded) in enumerate(zip(parts, folded_parts)):
        leaf = offset == leaf_offset
        kind = leaf_kind if leaf else "directory"
        explicit = leaf and kind == "directory"
        slot = children.get(folded)
        if slot is None:
            # An explicit directory needs a descendant that already implied it.
            if leaf_kind == "directory":
                return "absent", None, ()
            slot = _Component(part, kind, explicit, {} if kind == "directory" else None)
            changes.append((children, folded, slot))
        elif slot.spelling != part or slot.kind != kind:
            return "duplicate", (offset, slot.spelling, kind, slot.kind), ()
        elif kind == "file" or (explicit and slot.explicit):
            return "duplicate", None, ()
        elif explicit:
            changes.append((children, folded, slot._replace(explicit=True)))
        children = slot.children
    return "ok", None, changes


def _explicit_directories_have_descendants(state):
    """Every explicit directory component has an admitted child."""
    pending = [state["components"]]
    while pending:
        for slot in pending.pop().values():
            if slot.children:
                pending.append(slot.children)
            elif slot.explicit:
                return False
    return True


def _refuse_orphan_directory(archive_kind):
    fail(f"unexpected {archive_kind} member: directory has no admitted file descendant. "
         "Remove the directory entry or include an allowed file beneath it.")


def _refuse_orphan_directories(archive_kind, state):
    """A directory entry with no admitted descendant is refused."""
    if not _explicit_directories_have_descendants(state):
        _refuse_orphan_directory(archive_kind)


def _bounded_digest(value):
    """Hash a bounded prefix. Do not encode an unbounded untrusted string."""
    if not isinstance(value, str):
        return "member-sha256=unavailable"
    sample = value[:NAME_LIMIT]
    try:
        raw = sample.encode("utf-8", "surrogatepass")
    except UnicodeError:
        return "member-sha256=unavailable"
    return "member-sha256=" + hashlib.sha256(raw).hexdigest()[:16]


def _screen_text(value):
    """Canonicalize and redact the entire bounded value before display."""
    if not isinstance(value, str):
        return "member-sha256=unavailable"
    # Length and line breaks before encode or normalize. A break is refused, not folded.
    if len(value) > NAME_LIMIT or any(char in value for char in LINE_BREAKS):
        return _bounded_digest(value)
    try:
        canonical = unicodedata.normalize("NFC", value)
    except (ValueError, UnicodeError):
        return _bounded_digest(value)
    return _SECRET_RE.sub("[REDACTED]", canonical)


def public_text(value):
    return _screen_text(value)[:TEXT_LIMIT]


def _component_excerpt(text, difference):
    if len(text) <= TEXT_LIMIT:
        return text
    start = max(0, difference - TEXT_LIMIT // 2)
    leading = "..." if start else ""
    end = start + TEXT_LIMIT - len(leading)
    if end < len(text):
        return leading + text[start:end - 3] + "..."
    return leading + text[start:end]


def _component_excerpts(part, previous):
    part, previous = _screen_text(part), _screen_text(previous)
    if part == previous:
        return part[:TEXT_LIMIT], previous[:TEXT_LIMIT]
    difference = next((index for index, (left, right) in enumerate(zip(part, previous)) if left != right),
                      min(len(part), len(previous)))
    return _component_excerpt(part, difference), _component_excerpt(previous, difference)


def _refuse_duplicate(archive_kind, name, parts, conflict):
    message = "duplicate " + archive_kind + " member: " + public_text(name)
    if conflict is not None:
        offset, spelling, kind, previous_kind = conflict
        part, existing = _component_excerpts(parts[offset], spelling)
        prefix = "/".join(parts[:offset + 1])
        previous = "/".join(parts[:offset] + [spelling])
        reason = "spelling conflict" if kind == previous_kind else "file/directory conflict"
        message += (f" ({reason}: component {part} [{kind}], "
                    f"existing component {existing} [{previous_kind}], "
                    f"conflicting prefix: {public_text(prefix)}, "
                    f"existing prefix: {public_text(previous)})")
    fail(message)


def _admission_state():
    return {"root": None, "names": {}, "folded": set(), "components": {},
            "templates": set(), "info_roots": set()}


def _component_allowed(part, folded):
    return (part.lower() not in FORBIDDEN_DIRS and
            PurePosixPath(part).suffix.lower() not in FORBIDDEN_SUFFIXES and
            unicodedata.normalize("NFC", part) == part and
            _portable_component(part, folded) and _canonical_component(part, folded))


def _preflight_member_name(archive_kind, name, effective_name, extra):
    """Validate the archive spelling and return its key and normalized components."""
    forbidden = "forbidden " + archive_kind + " member: "
    # Bound before comparison, splitting, normalization or path parsing.
    if (not isinstance(name, str) or not name or len(name) > NAME_LIMIT or
            any(char in name for char in LINE_BREAKS)):
        fail(forbidden + public_text(name))
    # Some zipfile versions apply Unicode Path records and others ignore them.
    # Require one name in every version and reject the alternate-name field.
    if not isinstance(effective_name, str) or name != effective_name:
        fail(forbidden + public_text(name))
    if not isinstance(extra, bytes) or len(extra) > ZIP_EXTRA_LIMIT:
        fail(forbidden + public_text(name))
    offset = 0
    while offset < len(extra):
        if len(extra) - offset < 4:
            fail(forbidden + public_text(name))
        field_id = int.from_bytes(extra[offset:offset + 2], "little")
        field_size = int.from_bytes(extra[offset + 2:offset + 4], "little")
        if field_id == 0x7075 or field_size > len(extra) - offset - 4:
            fail(forbidden + public_text(name))
        offset += 4 + field_size
    key = name[:-1] if name.endswith("/") else name
    raw_parts = key.split("/")
    parts = [part.rstrip(" .") for part in raw_parts]
    # Keep one component spelling on Windows and POSIX.
    if ("\\" in name or any(part in ("", ".", "..") for part in parts) or
            any(re.match(r"^[A-Za-z]:", part) for part in parts) or
            parts != raw_parts):
        fail(forbidden + public_text(name))
    folded_parts = [_fold_part(part) for part in parts]
    if any(not _component_allowed(part, folded) for part, folded in zip(parts, folded_parts)):
        fail(forbidden + public_text(name))
    return key, parts, folded_parts


def _wheel_file_allowed(subject, parts, location):
    """The single allowlist outside dist-info, shared with the checkout scan."""
    if "_data" in parts:
        return subject in ASSETS
    if location == _TEMPLATE_LOCATION:
        return subject in TEMPLATES
    suffix = PurePosixPath(subject).suffix
    if location == _TEAM_TEMPLATES_LOCATION:
        return suffix in TEAM_TEMPLATE_SUFFIXES
    return subject in ASSETS or (location is None and parts[0] in PACKAGES and suffix == ".py")


def admit_member(archive_kind, name, effective_name, member_type, size, state,
                 compressed_size=0, extra=b"", mode=0):
    """The only member admission: (a) names, (b) shape, (c) refusals, (d) allowlists.

    Adapters visit files before directories. Each folded component is indexed
    under its parent with one spelling, one kind and an explicit-directory flag.
    A directory entry is admitted only when a file already recorded that
    component. No archive member is ignored; the only success result is 'admitted'.
    """
    key, parts, folded_parts = _preflight_member_name(archive_kind, name, effective_name, extra)
    unexpected = "unexpected " + archive_kind + " member: "
    logical = key
    root = state["root"]
    if archive_kind == "sdist":
        if root is None:
            root = parts[0]
            if (root in PACKAGES or root.endswith(".dist-info") or
                    not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+!-]*", root)):
                fail(unexpected + public_text(name))
        if (parts[0] != root or
                (len(parts) == 1 and member_type != tarfile.DIRTYPE)):
            fail(unexpected + public_text(name))
        logical = key.partition("/")[2]
    directory = name.endswith("/") if archive_kind == "wheel" else member_type == tarfile.DIRTYPE
    leaf_kind = "directory" if directory else "file"
    previous_kind = state["names"].get(key)
    if previous_kind is not None:
        # An exact full name has identical ancestors. Only its leaf kind can conflict.
        conflict = None
        if leaf_kind != previous_kind:
            conflict = (len(parts) - 1, parts[-1], leaf_kind, previous_kind)
        _refuse_duplicate(archive_kind, name, parts, conflict)
    folded_key = "/".join(folded_parts)
    if folded_key in state["folded"]:
        _, conflict, _ = _stage_components(parts, folded_parts, leaf_kind, state["components"])
        _refuse_duplicate(archive_kind, name, parts, conflict)
    # (b) A ZIP directory needs both the slash and consistent metadata, with
    # neither stored nor compressed bytes. Tar directories need zero size.
    if archive_kind == "wheel":
        valid_type = member_type in ((0, stat.S_IFDIR) if directory else (0, stat.S_IFREG))
        valid_shape = valid_type and (not directory or (size == 0 and compressed_size == 0))
    else:
        valid_shape = ((directory and size == 0) or
                       (member_type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not name.endswith("/")))
    if not valid_shape or size < 0 or compressed_size < 0:
        fail(unexpected + public_text(name))
    if (archive_kind == "wheel" and logical.endswith(".dist-info/METADATA") and
            size > METADATA_LIMIT):
        fail(unexpected + public_text(name))
    # (c) The same prefix table, case-folded, before any generic admission.
    # An exact asset is a file permission, never a directory exception.
    folded_logical = folded_key.partition("/")[2] if archive_kind == "sdist" else folded_key
    location = _matched_location(folded_logical)
    # The file may follow its neighbour. Check the pair after admission.
    subject = logical if directory else logical.removesuffix(".license")
    if "_data" in parts and (directory or subject not in ASSETS):
        fail(unexpected + public_text(name))
    if location == _TEAM_TEMPLATES_LOCATION and not directory:
        if PurePosixPath(subject).suffix not in TEAM_TEMPLATE_SUFFIXES:
            fail(unexpected + public_text(name))
        # pip keeps an execute bit on POSIX. A template is data, not a program.
        if not isinstance(mode, int) or mode & 0o111:
            fail(unexpected + public_text(name))
    # (d) A directory inherits permission only from an already admitted file;
    # that file has passed these same location and allowlist rules. The sdist
    # deliberately has no whole-tree file allowlist beyond (a)-(c).
    # Implied directories and explicit entries share one per-parent index.
    info = re.fullmatch(r"aegis_guardrails-[A-Za-z0-9_.+!-]+\.dist-info", parts[0])
    claim, conflict, changes = _stage_components(parts, folded_parts, leaf_kind, state["components"])
    if claim == "duplicate":
        _refuse_duplicate(archive_kind, name, parts, conflict)
    if claim == "absent":
        _refuse_orphan_directory(archive_kind)
    if directory or archive_kind == "sdist":
        allowed = True
    elif info:
        allowed = "/".join(parts[1:]) in DIST_INFO
    else:
        allowed = _wheel_file_allowed(subject, parts, location)
    if not allowed:
        fail(unexpected + public_text(name))
    # (e) All checks completed. Record the member and its components together.
    state["root"] = root
    state["names"][key] = leaf_kind
    state["folded"].add(folded_key)
    for children, folded, slot in changes:
        children[folded] = slot
    if not directory and archive_kind == "wheel":
        state["templates"].update({logical} & TEMPLATES)
        if info:
            state["info_roots"].add(parts[0])
    return "admitted"


def check_metadata(data):
    metadata = BytesParser().parsebytes(data, headersonly=True)
    if metadata.get_all("Name") != ["aegis-guardrails"] or metadata.get_all("Provides-Extra") != ["dev"]:
        fail("wheel metadata must name aegis-guardrails and only the dev extra")
    for requirement in metadata.get_all("Requires-Dist", []):
        parts = str(requirement).split(";", 1)
        if len(parts) != 2 or not re.fullmatch(r"extra\s*==\s*(['\"])dev\1", parts[1].strip()):
            fail("wheel metadata contains a runtime or unsupported requirement: " + public_text(requirement))
    return metadata


_LICENSE_CLASSIFIER = re.compile(r"\blicense\s*:\s*:", re.IGNORECASE)


def _file_list_error(reason, filename, name):
    # Preserve wheel and root diagnostics. Identify an inner copy without
    # reproducing any of its header values.
    if "/" in filename:
        fail(reason + " License-File in " + public_text(filename))
    fail(reason + " License-File: " + public_text(name))


def _check_license_metadata(metadata, filename):
    label = public_text(filename)
    values = metadata.get_all("License", []) + metadata.get_all("License-Expression", [])
    if values != [LICENSE_EXPRESSION]:
        fail("expected one approved licence value in " + label)
    names = metadata.get_all("License-File", [])
    declared = set()
    for value in names:
        name = str(value)
        if name not in LICENSE_SHA256:
            _file_list_error("unknown", filename, name)
        if name in declared:
            _file_list_error("duplicate", filename, name)
        declared.add(name)
    # A source PKG-INFO may omit the file list, never the classifier check.
    if names or filename == "METADATA":
        for name in LICENSE_FILES:
            if name not in declared:
                _file_list_error("missing", filename, name)
    if metadata.defects:
        fail("malformed metadata in " + label)
    for value in metadata.get_all("Classifier", []):
        # The project emits plain classifiers. Encoded words could disguise one.
        if "=?" in str(value) or _LICENSE_CLASSIFIER.search(str(value)):
            fail("unexpected licence classifier in " + label)


def _legal_member_label(name):
    return ("License-File: " if name in LICENSE_SHA256 else "") + public_text(name)


def _read_legal_member(name, size, opener, member):
    label = _legal_member_label(name)
    if size > METADATA_LIMIT:
        fail("oversized " + label)
    try:
        with opener(member) as source:
            # Consume the entire bounded member so ZIP checks its CRC.
            data = source.read(METADATA_LIMIT)
    except (*WHEEL_READ_ERRORS, tarfile.TarError):
        fail("unreadable " + label)
    if len(data) != size:
        fail("unreadable " + label)
    return data


def _approved_project(text):
    # Match this project's literal lines, without depending on a TOML parser
    # in the release job. Reject escapes and multiline string lookalikes.
    if any(token in text for token in ("\\", '"""', "'''", "\x00")) or _LICENSE_CLASSIFIER.search(text):
        return False
    approved = f'license = "{LICENSE_EXPRESSION}"'
    file_list = "license-files = [\n" + "".join(f'    "{name}",\n' for name in LICENSE_FILES) + "]"
    block = f"\n{approved}\n{file_list}\n"
    text = "\n" + text + "\n"
    if block not in text:
        return False
    # Leave the declaration in place for the table and uniqueness checks.
    text = text.replace(block, f"\n{approved}\n", 1)
    project = found = False
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if stripped.startswith("["):
            project = stripped == "[project]"
        if line == approved and project and not found:
            found = True
        elif re.search(r"\blicen[cs]e(?:\b|_)", line, re.IGNORECASE):
            return False
        # An external classifier file would bypass the literal-line check.
        if re.search(r"\bclassifiers\b", line, re.IGNORECASE) and not (
                project and re.match(r"classifiers\s*=\s*\[", stripped)):
            return False
    return found


def _check_build_config(name, data):
    try:
        text = data.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        fail("unreadable " + public_text(name))
    if name == "pyproject.toml":
        if not _approved_project(text):
            fail("expected approved project licence in " + public_text(name))
    elif text.rstrip("\n") != "[egg_info]\ntag_build = \ntag_date = 0":
        fail("unexpected configuration in " + public_text(name))


def _check_legal_member(name, size, opener, member, *, pinned=None):
    data = _read_legal_member(name, size, opener, member)
    if PurePosixPath(name).name == "PKG-INFO":
        headers = BytesParser().parsebytes(data, headersonly=True)
        _check_license_metadata(headers, name)
    elif name in ("pyproject.toml", "setup.cfg"):
        _check_build_config(name, data)
    elif hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest() != LICENSE_SHA256[pinned or name]:
        fail("unexpected content for " + _legal_member_label(name))


def _is_license_location(name):
    path = PurePosixPath(name.casefold())
    return (path.name in {"metadata", "pkg-info", "pyproject.toml", "setup.cfg", "setup.py"} or
            (path.name == "metadata.json" and path.parent.name.endswith(".dist-info")) or
            path.name in LICENSE_LEAVES or path.name.endswith((".egg-info", ".license", ".licence")) or
            "licenses" in path.parts or "licences" in path.parts or
            re.match(r"(licen[cs]e|copying|notice|copyright)(?:[._-]|$)", path.name) is not None)


def _license_location_allowed(name, files):
    if name.endswith(".license"):
        subject = name.removesuffix(".license")
        return subject in files and not _is_license_location(subject)
    return not _is_license_location(name)


def _refuse_other_license_location(name, files):
    if not _license_location_allowed(name, files):
        fail("unexpected licence member: " + public_text(name))


def _check_source_metadata(archive, state):
    # Run only after admission and the required root files. A bundled
    # dist-info licence copy must match its pinned wheel counterpart too.
    files = {member.name.partition("/")[2] for member in archive.getmembers() if member.isfile()}
    for member in archive.getmembers():
        name = member.name.partition("/")[2]
        if not member.isfile() or name in LICENSE_SHA256 or name == "PKG-INFO":
            continue
        if name in ("pyproject.toml", "setup.cfg") or name.endswith("/PKG-INFO"):
            _check_legal_member(name, member.size, archive.extractfile, member)
            continue
        parent, _, suffix = name.partition("/")
        if parent.endswith(".dist-info"):
            pinned = next((key for key, paths in LICENSE_MEMBERS.items() if suffix in paths), None)
            if pinned:
                _check_legal_member(name, member.size, archive.extractfile, member, pinned=pinned)
                continue
        _refuse_other_license_location(name, files)
    if state["names"].get(f"{state['root']}/pyproject.toml") != "file":
        fail("missing sdist " + public_text("pyproject.toml"))


def check_licenses(wheel, root, metadata):
    _check_license_metadata(metadata, "METADATA")
    # Admission has already checked file types, duplicates and the sole dist-info root.
    for name in LICENSE_FILES:
        matches = []
        for suffix in LICENSE_MEMBERS[name]:
            try:
                matches.append(wheel.getinfo(root + "/" + suffix))
            except KeyError:
                continue
        if len(matches) != 1 or not matches[0].file_size:
            fail("expected one non-empty member for License-File: " + public_text(name))
        member = matches[0]
        _check_legal_member(name, member.file_size, wheel.open, member)


def _checkout_bytes(name, rule):
    """Walk admitted POSIX components from this script's own checkout."""
    parts = name.split("/")
    try:
        with ExitStack() as stack:
            parent = CHECKOUT
            if DESCRIPTOR_WALK:
                parent = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
                stack.callback(os.close, parent)
            for index, part in enumerate(parts):
                last = index == len(parts) - 1
                with os.scandir(parent) as entries:
                    entry = next((item for item in entries if item.name == part), None)
                    if entry is None or entry.is_symlink():
                        raise OSError
                    if not (entry.is_file if last else entry.is_dir)(follow_symlinks=False):
                        raise OSError
                if DESCRIPTOR_WALK:
                    flags = os.O_RDONLY | os.O_NOFOLLOW | (os.O_NONBLOCK if last else os.O_DIRECTORY)
                    parent = os.open(part, flags, dir_fd=parent)
                    stack.callback(os.close, parent)
                else:
                    # Windows lacks openat. Inspect every component before
                    # opening the file in binary mode in the trusted checkout.
                    parent = os.path.join(parent, part)
                    if last:
                        parent = os.open(parent, os.O_RDONLY | getattr(os, "O_BINARY", 0))
                        stack.callback(os.close, parent)
            info = os.fstat(parent)
            if not stat.S_ISREG(info.st_mode) or not 0 <= info.st_size <= SOURCE_LIMIT:
                raise OSError
            data = bytearray()
            while len(data) < info.st_size:
                chunk = os.read(parent, min(65536, info.st_size - len(data)))
                if not chunk:
                    raise OSError
                data.extend(chunk)
            return bytes(data)
    except (OSError, ValueError, OverflowError):
        fail(rule + ": unavailable checkout member " + public_text(name))


def _checkout_version():
    data = _checkout_bytes("aegis_core/_version.py", "version").replace(b"\r\n", b"\n")
    version = None
    for line in io.BytesIO(data):
        line = line.removesuffix(b"\n")
        if line.startswith(b"__version__"):
            match = _VERSION_LINE.fullmatch(line)
            if not match or version is not None:
                fail("version: expected one checkout version")
            version = match[1].decode("ascii")
    if version is None:
        fail("version: expected one checkout version")
    return version


def _compare_checkout(name, data, rule="P4"):
    expected = _checkout_bytes(name, rule)
    if data.replace(b"\r\n", b"\n") != expected.replace(b"\r\n", b"\n"):
        fail(rule + ": differs from checkout member " + public_text(name))


def _read_member(name, size, opener, member):
    if size > SOURCE_LIMIT:
        fail("P4: oversized checkout member " + public_text(name))
    try:
        with opener(member) as stream:
            data = stream.read(SOURCE_LIMIT)
    except (*WHEEL_READ_ERRORS, tarfile.TarError):
        fail("unreadable member " + public_text(name))
    if len(data) != size:
        fail("unreadable member " + public_text(name))
    return data


def _check_headers(name, data, version):
    """P1 operates on physical lines. The email parser can discard or unfold them."""
    seen, names, spellings = set(), set(), set()
    stream = io.BytesIO(data)
    for raw in stream:
        line = raw[:-2] if raw.endswith(b"\r\n") else raw.removesuffix(b"\n")
        if not line:
            break
        if not re.fullmatch(rb"[ -~]+", line):
            fail("P1: non-printable metadata line in " + public_text(name))
        text = line.decode("ascii")
        key = text.partition(":")[0]
        if key == "Requires-Dist":
            spellings.add(text in OLD_REQUIREMENTS)
        if ((text not in PINNED_LINES and text != "Version: " + version)
                or text in seen or (key in names and key not in REPEATABLE) or len(spellings) > 1):
            fail("P1: unexpected metadata line in " + public_text(name))
        seen.add(text)
        names.add(key)
    return stream.read()


def _check_descriptions(metadata, version):
    # Check all headers first, including those of a second source copy.
    bodies = [_check_headers(name, data, version) for name, data in metadata.items()]
    for body in bodies:
        if body:
            _compare_checkout("README.md", body, "P2")


def _generated_error(name):
    fail("P3: unexpected generated member " + public_text(name))


def _check_listing(name, data, expected):
    """Consume one unquoted line per file. Only the last LF is optional."""
    for line in io.BytesIO(data):
        row = line.removesuffix(b"\n")
        if row not in expected:
            _generated_error(name)
        expected.remove(row)
    if expected:
        _generated_error(name)


_DATA_ROOTS = {"rules", "skills"}
_DATA_PREFIXES = tuple(f"{_DATA_LOCATION}/{part}/" for part in _DATA_ROOTS)


def _folder_identity(path):
    info = os.lstat(path)
    if (not stat.S_ISDIR(info.st_mode) or not info.st_ino or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise OSError
    return info.st_dev, info.st_ino


def _checkout_folder(folder, stack):
    """Walk from the checkout root and reject links at every component.

    Without descriptors, an exchange reversed before the second check goes
    unnoticed. Programs that can write to the checkout during verification
    are trusted, since they can also remove a required file before the scan.
    """
    parent = CHECKOUT
    if DESCRIPTOR_WALK:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        parent = os.open(parent, flags)
        stack.callback(os.close, parent)
    else:
        folders = [(parent, _folder_identity(parent))]
    for part in folder.split("/") if folder else ():
        if DESCRIPTOR_WALK:
            parent = os.open(part, flags, dir_fd=parent)
            stack.callback(os.close, parent)
        else:
            parent = os.path.join(parent, part)
            folders.append((parent, _folder_identity(parent)))
    if not DESCRIPTOR_WALK:
        def recheck():
            for path, identity in folders:
                if _folder_identity(path) != identity:
                    raise OSError

        stack.callback(recheck)
    return parent


def _required_wheel_files():
    """Yield wheel and checkout names. Resolve licence pairs within each folder."""
    pending = [("", "")]
    while pending:
        folder, prefix = pending.pop()
        files = {}
        try:
            with ExitStack() as stack:
                parent = _checkout_folder(folder, stack)
                with os.scandir(parent) as entries:
                    for entry in entries:
                        part = entry.name
                        if not folder and part not in PACKAGES and part not in _DATA_ROOTS:
                            continue
                        if (len(prefix) + len(part) > NAME_LIMIT or
                                not _component_allowed(part, _fold_part(part))):
                            continue
                        path = folder + "/" + part if folder else part
                        name = prefix + part
                        if entry.is_dir(follow_symlinks=False):
                            if not folder and part in _DATA_ROOTS:
                                name = _DATA_LOCATION + "/" + part
                            pending.append((path, name + "/"))
                        elif folder:
                            location = _matched_location(_fold_part(name))
                            if _wheel_file_allowed(name.removesuffix(".license"), name.split("/"), location):
                                files[name] = path
        except (OSError, ValueError, OverflowError):
            fail("P6: unreadable checkout folder " + public_text(folder or "."))
        for name, path in files.items():
            if _license_location_allowed(name, files):
                yield name, path


def _check_required_wheel_files(files):
    missing = 0
    sample = []
    for name, path in _required_wheel_files():
        if name in files:
            continue
        missing += 1
        if len(sample) == DIST_SAMPLE_LIMIT:
            if path >= sample[-1]:
                continue
            sample.pop()
        insort(sample, path)
    if missing:
        shown = ", ".join(public_text(path) for path in sample)
        fail("P6: the checkout folder has files that the wheel lacks: "
             f"missing={missing}, sample=[{shown}], omitted={missing - len(sample)}. "
             "Build again from this folder, or remove files that do not belong to it.")


def _check_wheel_contents(wheel, root, metadata):
    version = _checkout_version()
    _check_descriptions({"METADATA": metadata}, version)
    if root != f"aegis_guardrails-{version}.dist-info":
        fail("P5: unexpected wheel dist-info folder " + public_text(root))

    prefix = root + "/"
    files = {item.filename: item for item in wheel.infolist() if not item.is_dir()}

    def read(name):
        item = files[name]
        return _read_member(name, item.file_size, wheel.open, item)

    for leaf in ("WHEEL", *GENERATED_TEXT):
        name = prefix + leaf
        if name in files:
            text = read(name).replace(b"\r\n", b"\n")
            if leaf == "WHEEL":
                if not WHEEL_TEXT.fullmatch(text):
                    _generated_error(name)
            elif text != GENERATED_TEXT[leaf]:
                _generated_error(name)
    record = prefix + "RECORD"
    if record in files:
        data = read(record).replace(b"\r\n", b"\n")
        expected = {record.encode() + b",,"}
        for name in files:
            if name == record:
                continue
            content = read(name)
            digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=")
            expected.add(name.encode() + b",sha256=" + digest + b"," + str(len(content)).encode())
        _check_listing(record, data, expected)

    # Admission closes the dist-info namespace. P1, P3 and the six pinned
    # licence copies account for every admitted file in that folder.
    for name in files:
        if name.startswith(prefix):
            continue
        path = name
        if name.startswith(_DATA_PREFIXES):
            path = name.removeprefix(_DATA_LOCATION + "/")
        _compare_checkout(path, read(name))
    _check_required_wheel_files(files)


def _check_source_contents(archive, root):
    version = _checkout_version()
    files = {item.name.partition("/")[2]: item for item in archive.getmembers() if item.isfile()}

    def read(name):
        item = files[name]
        return _read_member(name, item.size, archive.extractfile, item)

    inner = EGG_INFO + "PKG-INFO"
    metadata = {name: read(name) for name in ("PKG-INFO", inner) if name in files}
    _check_descriptions(metadata, version)
    if root not in (f"aegis_guardrails-{version}", f"aegis-guardrails-{version}"):
        fail("P5: unexpected source folder " + public_text(root))

    for item in archive.getmembers():
        name = item.name.partition("/")[2]
        if any(part.casefold().endswith(".egg-info") for part in name.split("/")):
            if item.isdir() and name == EGG_INFO.rstrip("/"):
                continue
            if not (item.isfile() and name.startswith(EGG_INFO) and name[len(EGG_INFO):] in EGG_FILES):
                _generated_error(name)
    if inner in metadata and metadata[inner] != metadata["PKG-INFO"]:
        _generated_error(inner)
    for leaf, expected in {**GENERATED_TEXT, "dependency_links.txt": b"\n"}.items():
        name = EGG_INFO + leaf
        if name in files and read(name).replace(b"\r\n", b"\n") != expected:
            _generated_error(name)
    requires = EGG_INFO + "requires.txt"
    if requires in files:
        lines = read(requires).replace(b"\r\n", b"\n").split(b"\n", len(DEV_REQUIREMENTS) + 3)
        if (lines[:2] != [b"", b"[dev]"] or lines[-1:] != [b""]
                or sorted(lines[2:-1]) != sorted(req.encode() for req in DEV_REQUIREMENTS)):
            _generated_error(requires)
    sources = EGG_INFO + "SOURCES.txt"
    if sources in files:
        data = read(sources).replace(b"\r\n", b"\n")
        expected = {name.encode() for name in files if name not in ("PKG-INFO", "setup.cfg")}
        if "setup.cfg" in files and b"\nsetup.cfg\n" in b"\n" + data + b"\n":
            expected.add(b"setup.cfg")
        _check_listing(sources, data, expected)

    for name in files:
        if name not in ("PKG-INFO", "setup.cfg") and not name.startswith(EGG_INFO):
            _compare_checkout(name, read(name))


def check_wheel(path):
    try:
        with zipfile.ZipFile(path) as wheel:
            state, metadata = _admission_state(), []
            members = sorted(wheel.infolist(), key=lambda member:
                             member.orig_filename.endswith("/") or
                             stat.S_IFMT(member.external_attr >> 16) == stat.S_IFDIR)
            for member in members:
                name = member.orig_filename
                unix = member.external_attr >> 16
                # Opening checks the local-header name against the central
                # spelling for every member; no payload read is needed for it.
                with wheel.open(member) as source:
                    admit_member("wheel", name, member.filename, stat.S_IFMT(unix),
                                 member.file_size, state, member.compress_size, member.extra,
                                 mode=stat.S_IMODE(unix))
                    if name.endswith(".dist-info/METADATA"):
                        metadata.append(source.read(METADATA_LIMIT))
            _refuse_orphan_directories("wheel", state)
            if state["templates"] != TEMPLATES:
                shown = ", ".join(public_text(item) for item in sorted(state["templates"] ^ TEMPLATES))
                fail("wheel template allowlist mismatch: " + shown)
            if len(state["info_roots"]) != 1:
                fail("unexpected wheel member: multiple dist-info directories")
            if len(metadata) != 1:
                fail("wheel metadata must contain exactly one METADATA file")
            headers = check_metadata(metadata[0])
            root, = state["info_roots"]
            check_licenses(wheel, root, headers)
            files = {name for name, kind in state["names"].items() if kind == "file"}
            for name, kind in state["names"].items():
                if kind == "file" and not name.startswith(root + "/"):
                    _refuse_other_license_location(name, files)
            _check_wheel_contents(wheel, root, metadata[0])
    except WHEEL_READ_ERRORS as exc:
        fail("invalid wheel: " + public_text(str(exc)))


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fail(msg):
    print(f"verify_dist: {msg}", file=sys.stderr)
    sys.exit(1)


def _dist_member_name(name):
    """A digest names one file in the dist directory. Refuse a path component."""
    if (not isinstance(name, str) or not name or name in (".", "..") or
            len(name) > NAME_LIMIT or _DIST_NAME_FORBIDDEN.search(name)):
        fail("refused dist name: " + public_text(name))
    return name


def _signed_basename(path):
    """A SHA256SUMS name is one line. Refuse a break; do not join it into the record."""
    return _dist_member_name(os.path.basename(path))


def _entry_kind(entry):
    """Classify one directory entry. Never follow a symlink to decide."""
    if entry.is_symlink():
        return "symlink"
    if entry.is_file(follow_symlinks=False):
        return "file"
    if entry.is_dir(follow_symlinks=False):
        return "directory"
    # The predicates can all return false after an entry disappears.
    mode = entry.stat(follow_symlinks=False).st_mode
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    return "other"


def _missing_path(error):
    return (isinstance(error, FileNotFoundError) and
            getattr(error, "winerror", None) in (None, _WIN_FILE_NOT_FOUND, _WIN_PATH_NOT_FOUND))


def _check_scan_open_error(directory, error, stat_directory):
    """Resolve ambiguous Windows scan-open errors with one target probe."""
    winerror = getattr(error, "winerror", None)
    if winerror in (_WIN_FILE_NOT_FOUND, _WIN_PATH_NOT_FOUND):
        try:
            mode = stat_directory(directory).st_mode
        except (OSError, ValueError) as probe_error:
            if _missing_path(probe_error):
                fail("distribution directory is missing")
        else:
            if winerror == _WIN_FILE_NOT_FOUND and stat.S_ISDIR(mode):
                return
    elif _missing_path(error):
        fail("distribution directory is missing")
    fail("distribution directory is unreadable")


def _dist_matches(directory, scan_directory, stat_directory):
    """Count matching entries and reserve a sample slot for the first irregular one."""
    counts = {"wheel": 0, "sdist": 0, "irregular": 0}
    sample = []
    first_irregular = None
    try:
        scan = scan_directory(directory)
    except OSError as error:
        _check_scan_open_error(directory, error, stat_directory)
        return counts, sample
    except ValueError:
        fail("distribution directory is unreadable")
    try:
        with scan as entries:
            for entry in entries:
                name = entry.name
                if not isinstance(name, str):
                    continue
                lowered = name[-7:].lower()
                if lowered.endswith(".whl"):
                    kind = "wheel"
                elif lowered.endswith(".tar.gz"):
                    kind = "sdist"
                else:
                    continue
                shape = _entry_kind(entry)
                row = (name, kind, shape)
                counts[kind if shape == "file" else "irregular"] += 1
                if shape != "file" and (first_irregular is None or row < first_irregular):
                    first_irregular = row
                if len(sample) == DIST_SAMPLE_LIMIT:
                    if name >= sample[-1][0]:
                        continue
                    sample.pop()
                insort(sample, row)
    except OSError:
        fail("distribution directory is unreadable")
    if first_irregular is not None and first_irregular not in sample:
        sample[-1] = first_irregular
    return counts, sample


def _inventory_name(name):
    if len(name) > NAME_LIMIT or not name.isprintable():
        screened = _bounded_digest(name)
    else:
        screened = public_text(name)
    return json.dumps(screened, ensure_ascii=False)


def dists(d, *, scan_directory=os.scandir, stat_directory=os.stat):
    """The one regular wheel and the one regular sdist. Anything else refuses."""
    counts, sample = _dist_matches(d, scan_directory, stat_directory)
    wheels, sdists, irregular = counts["wheel"], counts["sdist"], counts["irregular"]
    if irregular or wheels != 1 or sdists != 1:
        shown = ", ".join(f"{kind} {shape} {_inventory_name(name)}" for name, kind, shape in sample)
        omitted = wheels + sdists + irregular - len(sample)
        fail(f"expected exactly one wheel and one sdist, found wheels={wheels}, sdists={sdists}, "
             f"irregular={irregular}, sample=[{shown}], omitted={omitted}")
    paths = {kind: os.path.join(d, name) for name, kind, _shape in sample}
    return [paths["wheel"], paths["sdist"]]


def check_sdist(path):
    """Tar metadata adapter; every member uses the wheel's admission primitive."""
    try:
        with tarfile.open(path, "r:gz") as archive:
            state = _admission_state()
            for member in sorted(archive.getmembers(), key=lambda member: member.isdir()):
                permission = member.mode if isinstance(member.mode, int) else None
                admit_member("sdist", member.name, member.name, member.type, member.size, state,
                             mode=stat.S_IMODE(permission) if permission is not None else -1)
            _refuse_orphan_directories("sdist", state)
            for name in (*LICENSE_FILES, "PKG-INFO"):
                path_in_archive = f"{state['root']}/{name}"
                if state["names"].get(path_in_archive) != "file":
                    fail("missing sdist " + _legal_member_label(name))
                member = archive.getmember(path_in_archive)
                _check_legal_member(name, member.size, archive.extractfile, member)
            _check_source_metadata(archive, state)
            _check_source_contents(archive, state["root"])
    except (tarfile.TarError, OSError, EOFError, ValueError, OverflowError, zlib.error) as exc:
        fail("invalid sdist: " + public_text(str(exc)))


def record(d, *, discover=dists):
    paths = discover(d)
    bases = [_signed_basename(path) for path in paths]
    check_wheel(paths[0])
    check_sdist(paths[1])
    lines = ["%s  %s\n" % (sha256(path), base) for path, base in zip(paths, bases)]
    # Explicit LF. Text mode would translate "\n" to CRLF on Windows, and verify refuses CR.
    with open(os.path.join(d, SUMS), "w", encoding="utf-8", newline="\n") as f:
        f.writelines(lines)
    sys.stdout.write("".join(lines))


# digest hex, two spaces, a bounded name, and the terminating newline.
_SUM_LINE_LIMIT = 64 + 2 + NAME_LIMIT + 1


def _sums_entries(path, present_names):
    """Validate bounded lines through EOF and retain digests only for discovered names."""
    expected = {}
    unexpected = 0
    sample = []
    with open(path, "rb") as handle:
        while True:
            blob = handle.readline(_SUM_LINE_LIMIT + 1)
            if not blob:
                break
            if len(blob) > _SUM_LINE_LIMIT:
                fail("refused dist name: member-sha256=overlong")
            if b"\x00" in blob or b"\r" in blob:
                fail("refused dist name: member-sha256=unavailable")
            try:
                line = blob.decode("utf-8")
            except UnicodeDecodeError:
                fail("refused dist name: member-sha256=unavailable")
            if not line.strip():
                continue
            body = line[:-1] if line.endswith("\n") else line
            parts = body.split("  ", 1)
            if len(parts) != 2:
                fail("refused dist name: " + public_text(body))
            digest, name = parts
            name = _dist_member_name(name)
            if name in present_names:
                expected[name] = digest
            else:
                unexpected += 1
                if len(sample) < DIST_SAMPLE_LIMIT:
                    sample.append(_inventory_name(name))
    return expected, unexpected, sample


def verify(d, *, discover=dists):
    wheel, sdist = discover(d)
    sums_path = os.path.join(d, SUMS)
    if not os.path.isfile(sums_path):
        fail(public_text(sums_path) + " is missing")
    present = {os.path.basename(wheel): (wheel, check_wheel),
               os.path.basename(sdist): (sdist, check_sdist)}
    expected, unexpected, sample = _sums_entries(sums_path, present.keys())
    missing = present.keys() - expected.keys()
    if missing or unexpected:
        found = ", ".join(_inventory_name(name) for name in sorted(present))
        absent = ", ".join(_inventory_name(name) for name in sorted(missing))
        shown = ", ".join(sample)
        fail(f"dist/ contents {found} do not match {SUMS}: missing=[{absent}], "
             f"unexpected={unexpected}, sample=[{shown}], omitted={unexpected - len(sample)}")
    for name, digest in sorted(expected.items()):
        path, check = present[name]
        actual = sha256(path)
        if actual != digest:
            fail(public_text(name) + ": sha256 " + actual + " != recorded " + public_text(digest))
        check(path)
        print(path)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("record", "verify"):
        fail("usage: verify_dist.py record|verify DIST_DIR")
    {"record": record, "verify": verify}[sys.argv[1]](sys.argv[2])
