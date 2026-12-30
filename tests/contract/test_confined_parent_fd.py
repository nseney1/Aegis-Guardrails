# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Structural guard and runtime contract for confined-handle descriptors.

Outside ``aegis_core/storage_confined.py``, the private descriptor names
``_parent``, ``_fd`` and ``_descriptors`` may be used only on ``self`` or
``cls``, and never via literal ``getattr``/``setattr``/``hasattr``/``delattr``.
"""
from __future__ import annotations

import ast
import errno
import os
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import pytest

from aegis_core import storage, storage_confined
from tests.helpers_census_cache import CENSUS_SOURCES, CensusSourceCache

REPO = Path(__file__).resolve().parents[2]
SCAN_ROOTS = ("aegis_core", "aegis_cli", "aegis_mcp", "aegis_sdk", "tools", "tests")
REPO_ROOTS = (*SCAN_ROOTS, "hooks")
OWNING_MODULE = "aegis_core/storage_confined.py"
PRIVATE_NAMES = frozenset({"_parent", "_fd", "_descriptors"})
_ATTR_CALLS = frozenset({"getattr", "setattr", "hasattr", "delattr"})


def private_descriptor_uses(tree: ast.AST) -> List[Tuple[int, str]]:
    """Return ``(line, text)`` for disallowed private descriptor attribute uses."""
    found: List[Tuple[int, int, str]] = []
    for node in getattr(tree, "census_nodes", None) or ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in PRIVATE_NAMES:
            if not (isinstance(node.value, ast.Name) and node.value.id in ("self", "cls")):
                found.append((node.lineno, getattr(node, "col_offset", 0), ast.unparse(node)))
        elif isinstance(node, ast.Call):
            fn = node.func
            callee = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else None)
            if callee in _ATTR_CALLS:
                args = (*node.args, *(kw.value for kw in node.keywords))
                if any(isinstance(v, ast.Constant) and isinstance(v.value, str) and v.value in PRIVATE_NAMES for v in args):
                    found.append((node.lineno, getattr(node, "col_offset", 0), ast.unparse(node)))
    return [(line, text) for line, _, text in sorted(found)]


def _scan_tree(
    root: Path = REPO, *, roots: Sequence[str] = REPO_ROOTS, source_cache: Optional[CensusSourceCache] = None,
) -> Tuple[List[Tuple[str, int, str]], Dict[str, int]]:
    cache = CENSUS_SOURCES if source_cache is None else source_cache
    findings: List[Tuple[str, int, str]] = []
    counts: Dict[str, int] = {}
    for folder in roots:
        base = root / folder
        if not base.is_dir():
            continue
        seen = 0
        for path in sorted(base.rglob("*.py")):
            if "__pycache__" in path.parts or path.is_symlink():
                continue
            seen += 1
            rel = path.relative_to(root).as_posix()
            if rel == OWNING_MODULE:
                continue
            for line, text in private_descriptor_uses(cache.read(path, rel)):
                findings.append((rel, line, text))
        counts[folder] = seen
    return sorted(findings), counts


def test_repository_has_no_private_descriptor_uses():
    findings, counts = _scan_tree(REPO)
    assert not findings, (
        "borrow the descriptor through the public parent_fd:\n"
        + "\n".join(f"{rel}:{line}: {text}" for rel, line, text in findings)
    )
    assert private_descriptor_uses(CENSUS_SOURCES.read(REPO / OWNING_MODULE, OWNING_MODULE))
    assert all(counts.get(folder, 0) >= 1 for folder in SCAN_ROOTS)
    if (REPO / "hooks").is_dir() and any((REPO / "hooks").rglob("*.py")):
        assert counts["hooks"] >= 1


def test_tree_scan_uses_census_cache_and_refuses_bad_sources(tmp_path):
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    hook = hooks / "probe.py"
    hook.write_text("handle._parent\n", encoding="utf-8")
    findings, counts = _scan_tree(tmp_path, source_cache=CensusSourceCache(max_entries=0))
    assert findings == [("hooks/probe.py", 1, "handle._parent")] and counts == {"hooks": 1}

    hook.write_text("def broken(\n", encoding="utf-8")
    with pytest.raises(SyntaxError) as syntax_error:
        _scan_tree(tmp_path, source_cache=CensusSourceCache(max_entries=0))
    assert syntax_error.value.filename == "hooks/probe.py"

    hook.write_bytes(b"#" + b"x" * (2 * 1024 * 1024))
    with pytest.raises(ValueError, match="^process census: source file size limit$"):
        _scan_tree(tmp_path, source_cache=CensusSourceCache(max_entries=0))


_BAD_SOURCES = [
    pytest.param("handle._parent\n", 1, id="direct-read"),
    pytest.param("alias = handle\nalias._parent\n", 1, id="alias"),
    pytest.param("alias: object = handle\nalias._fd\n", 1, id="annotated-alias"),
    pytest.param("def f(alias=handle):\n    return alias._parent\n", 1, id="func-default"),
    pytest.param("fn = lambda alias=handle: alias._fd\n", 1, id="lambda-default"),
    pytest.param("def wrap(c, a, b):\n    if c:\n        h = a\n    else:\n        h = b\n    return h\nwrap(1, x, y)._parent\n", 1, id="wrapper-if-branches"),
    pytest.param("def wrap() -> ConfinedFile:\n    ...\nwrap()._parent\n", 1, id="wrapper-return-annotation"),
    pytest.param("def outer():\n    def inner():\n        return handle._parent\n    with open_h() as handle:\n        return inner()\n", 1, id="nested-before-with"),
    pytest.param("def outer():\n    read = lambda: handle._fd\n    with open_h() as handle:\n        return read()\n", 1, id="lambda-before-with"),
    pytest.param("class C:\n    def m(self):\n        return self.handle._parent\n", 1, id="attr-of-attr"),
    pytest.param("handle._parent = 1\n", 1, id="write"),
    pytest.param("del handle._descriptors\n", 1, id="delete"),
    pytest.param('getattr(handle, "_parent")\n', 1, id="getattr"),
    pytest.param('setattr(handle, "_fd", 1)\n', 1, id="setattr"),
    pytest.param('hasattr(handle, "_descriptors")\n', 1, id="hasattr"),
    pytest.param('delattr(handle, "_parent")\n', 1, id="delattr"),
    pytest.param('getattr(handle, name="_parent")\n', 1, id="getattr-kw-name"),
    pytest.param('getattr(handle, "_parent", default=None)\n', 1, id="getattr-kw-default"),
    pytest.param('getattr(self, "_parent")\n', 1, id="getattr-on-self"),
    pytest.param(
        "match x:\n    case _ if handle._parent:\n        handle._fd\n", 2, id="match-guard-and-body",
        marks=pytest.mark.skipif(not hasattr(ast, "Match"), reason="requires ast.Match"),
    ),
]


@pytest.mark.parametrize("source,expected", _BAD_SOURCES)
def test_private_descriptor_uses_flags_disallowed_forms(source, expected):
    uses = private_descriptor_uses(ast.parse(source))
    assert len(uses) == expected
    assert all(isinstance(line, int) and line >= 1 and text for line, text in uses)


@pytest.mark.parametrize("source", [
    pytest.param("class C:\n    def m(self):\n        return self._parent\n", id="self-attr"),
    pytest.param("class C:\n    @classmethod\n    def m(cls):\n        return cls._fd\n", id="cls-attr"),
    pytest.param("handle.parent_fd\n", id="public-parent-fd"),
    pytest.param('text = "_parent _fd _descriptors"\n', id="in-string"),
    pytest.param("# handle._parent handle._fd handle._descriptors\n", id="in-comment"),
    pytest.param("_parent = 1\n_parent\n", id="plain-variable"),
])
def test_private_descriptor_uses_allows_safe_forms(source):
    assert private_descriptor_uses(ast.parse(source)) == []


class _UnrelatedHandle:
    """Plain non-storage handle used as an accepting runtime receiver control."""

    def __init__(self, descriptor: int):
        self._parent = descriptor
        self.closed = False

    @property
    def parent_fd(self) -> int:
        return self._parent

    def close(self) -> None:
        self.closed = True


def _read_public_parent(receiver, access: str) -> int:
    if access == "direct":
        return receiver.parent_fd
    if access == "aliased":
        alias = receiver
        return alias.parent_fd
    if access == "getattr":
        return getattr(receiver, "parent_fd")
    raise AssertionError(access)


@pytest.mark.parametrize("access", ["direct", "aliased", "getattr"])
@pytest.mark.parametrize("receiver_kind", ["confined", "unrelated"])
@pytest.mark.parametrize("state", ["open", "closed"])
def test_runtime_parent_fd_borrow_and_close_matrix(tmp_path, access, receiver_kind, state):
    if receiver_kind == "unrelated":
        unrelated = _UnrelatedHandle(99)
        if state == "closed":
            unrelated.close()
        assert _read_public_parent(unrelated, access) == 99
        return
    if not storage.confined_descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    root = tmp_path.resolve()
    parent = root / "parent"
    parent.mkdir()
    with storage.confined_file(root, ("parent", "file")) as handle:
        handle.publish_bytes(b"held")
        borrowed_fd = _read_public_parent(handle, access)
        info = handle.parent_stat()
        assert (os.fstat(borrowed_fd).st_dev, os.fstat(borrowed_fd).st_ino) == (info.st_dev, info.st_ino)
        assert not os.get_inheritable(borrowed_fd)
        with pytest.raises(AttributeError):
            handle.parent_fd = borrowed_fd
        parent.rename(root / "moved")
        parent.mkdir()
        (parent / "file").write_bytes(b"replacement")
        assert _read_public_parent(handle, access) == borrowed_fd
        assert os.stat("file", dir_fd=borrowed_fd, follow_symlinks=False).st_size == len(b"held")
        if state == "open":
            borrowed_parent = storage_confined.ConfinedParent(root, ("moved",), lambda: _read_public_parent(handle, access))
            direct_handle = storage_confined.ConfinedFile(borrowed_parent, "file")
            assert _read_public_parent(direct_handle, access) == borrowed_fd and direct_handle.read_bytes(16) == b"held"
    if state == "closed":
        with pytest.raises(storage.ConfinedFileError) as refused:
            _read_public_parent(handle, access)
        assert (refused.value.reason, refused.value.code) == ("closed", "CONFINED_CLOSED")
        assert str(refused.value) == "confined file context is closed"
        with pytest.raises(OSError) as closed_fd:
            os.fstat(borrowed_fd)
        assert closed_fd.value.errno == errno.EBADF
        with storage.confined_file(root, ("moved", "file")) as reopened:
            assert _read_public_parent(reopened, access) >= 0 and reopened.read_bytes(16) == b"held"


def test_runtime_borrowed_confined_parent_refuses_after_owner_close(tmp_path):
    if not storage.confined_descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    root = tmp_path.resolve()
    (root / "value").write_bytes(b"data")
    with storage.confined_file(root, ("anchor",)) as owner:
        fd = owner.parent_fd
        parent_ref = storage_confined.ConfinedParent(root, (), lambda: owner.parent_fd)
        handle = storage_confined.ConfinedFile(parent_ref, "value")
        assert handle.parent_fd == fd and parent_ref.lend() == fd and handle.read_bytes(16) == b"data"
    for action in (lambda: handle.parent_fd, lambda: parent_ref.lend()):
        with pytest.raises(storage.ConfinedFileError) as refused:
            action()
        assert (refused.value.reason, refused.value.code) == ("closed", "CONFINED_CLOSED")
    with pytest.raises(OSError) as closed_fd:
        os.fstat(fd)
    assert closed_fd.value.errno == errno.EBADF


def test_unsupported_platform_probe_refuses_before_opening(tmp_path, monkeypatch):
    monkeypatch.setattr(storage_confined, "descriptor_supported", lambda: False)
    with pytest.raises(storage.ConfinedFileError) as refused:
        with storage.confined_file(tmp_path, ("file",)):
            pytest.fail("unsupported platform must refuse before opening")
    assert (refused.value.reason, refused.value.code) == ("unsupported", "CONFINED_UNSUPPORTED")
    monkeypatch.setattr(storage_confined, "_walk_supported", lambda: False)
    with pytest.raises(storage.ConfinedFileError) as parent_refused:
        storage_confined.ConfinedParent(tmp_path, (), lambda: pytest.fail("must refuse before lending"))
    assert (parent_refused.value.reason, parent_refused.value.code) == ("unsupported", "CONFINED_UNSUPPORTED")
