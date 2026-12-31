# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Proved folder walk for one commit export.

The caller supplies the reader, the clock and the refusal function. Entries are
used only after the folder object that holds them has been proved. This module
imports none of the export service.
"""

__all__ = ("proved_files",)

_TYPE = 0o170000
_DIR = 0o040000
_FILE = 0o100000
_LINK = 0o120000
_GITLINK = 0o160000
_OWNER_EXEC = 0o100


def _mode(text, require):
    require(1 <= len(text) <= 6 and all(48 <= byte <= 55 for byte in text), "unsafe_tree")
    value = int(text, 8)
    kind = value & _TYPE
    if kind == _DIR:
        return None
    if kind == _GITLINK:
        require(False, "submodule")
    if kind == _LINK:
        return b"120000"
    require(kind == _FILE, "unsafe_tree")
    return b"100755" if value & _OWNER_EXEC else b"100644"


def _records(body, width, require):
    index, end = 0, len(body)
    while index < end:
        space = body.find(b" ", index, index + 7)
        require(space > index, "unsafe_tree")
        mode = _mode(body[index:space], require)
        start = space + 1
        stop = body.find(b"\0", start, start + 256)
        require(stop > start, "unsafe_tree")
        name = body[start:stop]
        require(b"/" not in name, "unsafe_tree")
        oid_at = stop + 1
        require(oid_at + width <= end, "unsafe_tree")
        yield name, mode, body[oid_at:oid_at + width].hex()
        index = oid_at + width


def _admit(parts, limit, components, require):
    require(0 < len(parts) <= components, "unsafe_tree")
    require(all(0 < len(part) <= 255 and part not in (b".", b"..") and part.lower() != b".git"
                for part in parts), "unsafe_tree")
    size = sum(len(part) for part in parts) + len(parts) - 1
    require(0 < size <= limit, "unsafe_tree")
    return b"/".join(parts)


def proved_files(root, read, clock, require, *, entries, path, components, listing):
    """Return proved ``(path, mode, oid)`` rows. One refusal stops the walk."""
    width = len(root) // 2
    require(width in (20, 32), "unsafe_tree")
    cache, files, seen_files, seen_dirs = {}, [], set(), set()
    objects = paths = folders = kept_files = kept_folders = 0

    def visit(oid, prefix):
        nonlocal objects, paths, folders, kept_files, kept_folders
        clock()
        folders += 1
        require(folders <= entries, "export_limit")
        if oid not in cache:
            remaining = listing - objects
            body = read(oid, remaining)
            require(type(body) is bytes and len(body) <= remaining, "export_limit")
            objects += len(body)
            rows = []
            for row in _records(body, width, require):
                # Every kept row is walked at least once, and the root is a folder
                # without a row. So the entry limit already holds here, for all
                # folder objects together, before a hostile one fills the memory.
                kept_files += row[1] is not None
                kept_folders += row[1] is None
                require(kept_files <= entries and kept_folders < entries, "export_limit")
                rows.append(row)
            cache[oid] = rows
        for name, mode, child in cache[oid]:
            parts = prefix + (name,)
            joined = _admit(parts, path, components, require)
            if mode is None:
                require(joined not in seen_files, "unsafe_tree")
                seen_dirs.add(joined)
            else:
                require(joined not in seen_files and joined not in seen_dirs, "unsafe_tree")
            paths += len(joined)
            require(paths <= listing, "export_limit")
            if mode is None:
                visit(child, parts)
                continue
            require(len(files) < entries, "export_limit")
            seen_files.add(joined)
            files.append((joined, mode, child))

    visit(root, ())
    return files
