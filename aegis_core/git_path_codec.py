"""Lossless Git path framing shared by discovery and effect custody."""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import stat
import sys

from aegis_core.gitsafe_policy import GitError

__all__ = ["MAX_MARKER_LINK_HOPS", "MAX_PATH_BYTES", "descriptor_supported", "git_path_recovery", "path_text",
           "read_marker"]

MAX_PATH_BYTES = 65536
MAX_MARKER_LINK_HOPS = 32

_RECOVERY = {
    "query": "Git path query refused. Check the selected checkout and retry.",
    "gitfile": "Git gitfile refused. Restore the worktree's .git file and retry.",
    "commondir": "Git commondir refused. Restore the worktree's commondir file and retry.",
}
_PATH_REFUSALS = frozenset({
    "git_path_unavailable", "git_path_limit", "git_path_invalid", "git_path_encoding", "git_path_record_invalid",
})


def git_path_recovery(error: BaseException) -> str | None:
    """Select fixed recovery advice for Git path refusals."""
    if not isinstance(error, GitError) or error.code not in _PATH_REFUSALS:
        return None
    source = getattr(error, "git_path_source", "query")
    return _RECOVERY.get(source, _RECOVERY["query"])


def descriptor_supported():
    """Whether this host can open a marker relative to held directories."""
    # Imported here so a hook that only decodes paths does not load this module.
    from aegis_core import storage_confined
    return os.name == "nt" or storage_confined.descriptor_supported()


def _generation(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _own(stack, close, handle):
    try:
        stack.callback(close, handle)
    except BaseException:
        close(handle)
        raise
    return handle


# patch target; loaded lazily so a path-only hook does not import the fence
pathlookup_fence = None


class _MarkerWalk:
    def __init__(self):
        self.hops = 0
        self.leaf_alias = False
        self.file_seen = False
        self.verification_failed = False
        self.require_file = False
        self.parent = None

    def link(self, leaf):
        self.hops += 1
        self.leaf_alias |= leaf
        if self.hops > MAX_MARKER_LINK_HOPS:
            self.verification_failed = True
            raise OSError

    def locate(self, path, open_root, entry):
        parents = [(Path(path.anchor), open_root(path))]
        pending = deque(path.parts[1:])
        while pending:
            name = pending.popleft()
            if name == ".":
                continue
            if name == "..":
                if len(parents) > 1:
                    parents.pop()
                continue
            leaf = not pending
            directory, descriptor = parents[-1]
            if leaf and self.parent is None:
                self.parent = directory
            value, alias = entry(descriptor, name, pending)
            if alias is None:
                if leaf:
                    return value
                parents.append((directory / name, value))
            else:
                target, require_directory = alias
                if require_directory:
                    pending.appendleft(".")
                if target.is_absolute():
                    parents = [(Path(target.anchor), open_root(target))]
                    pending.extendleft(reversed(target.parts[1:]))
                else:
                    pending.extendleft(reversed(target.parts))
        self.directory()

    def directory(self):
        if self.require_file:
            raise OSError
        raise _MarkerMissing

    def missing(self, pending):
        if ".." in pending or (self.hops and (pending or self.leaf_alias)):
            raise OSError
        raise _MarkerMissing


class _MarkerMissing(OSError):
    pass


@contextmanager
def _posix_marker(path, _checkout, walk, *, metadata_only=False):
    # Use the patch target when a test replaces it. Otherwise import here so a
    # hook that only decodes paths does not load the fence.
    fence = pathlookup_fence
    if fence is None:
        from aegis_core import pathlookup_fence as _fence
        open_directory, open_leaf = _fence.open_directory, _fence.open_leaf
    else:
        open_directory, open_leaf = fence.open_directory, fence.open_leaf
    with ExitStack() as stack:
        edges = []
        aliases = []

        def open_root(target):
            return _own(stack, os.close, open_directory(None, os.sep))

        def entry(parent, name, pending):
            leaf = not pending
            try:
                seen = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                walk.missing(pending)
            if stat.S_ISLNK(seen.st_mode):
                walk.link(leaf)
                try:
                    return None, _posix_alias_target(parent, name, seen, aliases)
                except OSError:
                    walk.verification_failed = True
                    raise
            if leaf:
                # A directory keeps the missing-file answer. Any other kind,
                # including a FIFO, socket or device, is unavailable.
                if stat.S_ISDIR(seen.st_mode):
                    walk.directory()
                if not stat.S_ISREG(seen.st_mode):
                    raise OSError
                walk.file_seen = True
                return (parent, name, seen), None
            if not stat.S_ISDIR(seen.st_mode):
                raise OSError
            child = _own(stack, os.close, open_directory(parent, name))
            identity = _directory_identity(seen)
            if _directory_identity(os.fstat(child)) != identity:
                raise OSError
            edges.append((parent, name, identity))
            return child, None

        parent, name, seen = walk.locate(path, open_root, entry)
        expected = _generation(seen)
        fd = None

        def verify_ancestors():
            try:
                for alias in aliases:
                    _verify_alias(alias)
                for ancestor, part, identity in edges:
                    visible = os.stat(part, dir_fd=ancestor, follow_symlinks=False)
                    if _directory_identity(visible) != identity:
                        raise OSError
            except OSError:
                walk.verification_failed = bool(aliases)
                raise

        def verify():
            try:
                visible = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if ((fd is not None and _generation(os.fstat(fd)) != expected)
                        or _generation(visible) != expected):
                    raise OSError
            except OSError:
                walk.verification_failed = True
                raise
            verify_ancestors()

        try:
            if not metadata_only:
                fd = _own(stack, os.close, open_leaf(parent, name))
                if _generation(os.fstat(fd)) != expected:
                    walk.verification_failed = True
                    raise OSError
            yield fd, expected, verify
        except OSError:
            # A read failure can trigger discovery fallback only while the marker, its
            # aliases and its ancestors still describe the location originally walked.
            if not walk.verification_failed:
                verify()
            raise


def _directory_identity(info):
    return info.st_dev, info.st_ino, info.st_mode


def _posix_alias_target(parent, name, seen, aliases):
    if not 0 <= seen.st_size <= MAX_PATH_BYTES:
        raise OSError
    alias = parent, name, _generation(seen)
    spelling = os.readlink(name, dir_fd=parent)
    if not spelling or len(spelling) > MAX_PATH_BYTES:
        raise OSError
    _verify_alias(alias)
    aliases.append(alias)
    return Path(spelling), spelling.endswith(("/", "/."))


def _verify_alias(alias):
    parent, name, expected = alias
    if _generation(os.stat(name, dir_fd=parent, follow_symlinks=False)) != expected:
        raise OSError


def _windows_alias_target(kernel, attributes, handle, walk, leaf):
    import ctypes
    from ctypes import wintypes
    import struct

    tag_info = (wintypes.DWORD * 2)()
    if not attributes(handle, 9, tag_info, ctypes.sizeof(tag_info)):  # FileAttributeTagInfo
        raise OSError
    directory = bool(tag_info[0] & 0x10)  # FILE_ATTRIBUTE_DIRECTORY
    if not tag_info[0] & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
        if leaf and directory:
            walk.directory()
        if not leaf and not directory:
            raise OSError
        walk.file_seen = leaf
        return None
    walk.link(leaf)
    if not directory:
        if not leaf:
            raise OSError
    symlink = tag_info[1] == 0xA000000C  # IO_REPARSE_TAG_SYMLINK
    if not symlink and tag_info[1] != 0xA0000003:  # IO_REPARSE_TAG_MOUNT_POINT
        raise OSError

    ioctl = kernel.DeviceIoControl
    ioctl.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                      ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p)
    ioctl.restype = wintypes.BOOL
    data = ctypes.create_string_buffer(16384)  # MAXIMUM_REPARSE_DATA_BUFFER_SIZE
    used = wintypes.DWORD()
    if not ioctl(handle, 0x900A8, None, 0, data, len(data), ctypes.byref(used), None):  # FSCTL_GET_REPARSE_POINT
        raise OSError
    header = 20 if symlink else 16
    if not header <= used.value <= len(data):
        raise OSError
    tag, size, _, offset, length, _, _ = struct.unpack_from("<I6H", data)
    if tag != tag_info[1] or size + 8 != used.value or offset % 2 or not length or length % 2:
        raise OSError
    flags = struct.unpack_from("<I", data, 16)[0] if symlink else 0
    start = header + offset
    if start + length > used.value:
        raise OSError
    value = data[start:start + length].decode("utf-16-le")
    if "\x00" in value:
        raise OSError
    # File-typed reparse text that ends in a separator, or a separator and a
    # dot, still requires a directory. A later link never lifts the requirement
    # that an earlier one set.
    needs_directory = directory or value.endswith(("\\", "/", "\\.", "/."))
    if not needs_directory:
        walk.require_file = True
    if flags == 1 and not Path(value).anchor:
        return Path(value), needs_directory
    if flags == 0 and value.startswith("\\??\\"):
        spelling = value[4:]
        target = Path("\\\\" + spelling[4:] if spelling.startswith("UNC\\") else spelling)
        if target.is_absolute():
            return target, needs_directory
    raise OSError


def _windows_file_identity(attributes, handle, walk):
    import ctypes

    # FileIdInfo contains the volume serial number and the 128-bit file ID.
    identity = (ctypes.c_uint64 * 3)()
    if not attributes(handle, 18, identity, ctypes.sizeof(identity)) or not any(identity[1:]):
        walk.verification_failed = True
        raise OSError
    return tuple(identity)


@contextmanager
def _windows_marker(path, checkout, walk, *, metadata_only=False):
    import ctypes
    from ctypes import wintypes
    import msvcrt

    class UnicodeString(ctypes.Structure):
        _fields_ = [("length", wintypes.USHORT), ("maximum", wintypes.USHORT),
                    ("buffer", wintypes.LPWSTR)]

    class ObjectAttributes(ctypes.Structure):
        _fields_ = [("length", wintypes.ULONG), ("root", wintypes.HANDLE),
                    ("name", ctypes.POINTER(UnicodeString)), ("attributes", wintypes.ULONG),
                    ("security", ctypes.c_void_p), ("quality", ctypes.c_void_p)]

    kernel = ctypes.WinDLL("kernel32")
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL
    attributes = kernel.GetFileInformationByHandleEx
    attributes.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    attributes.restype = wintypes.BOOL
    open_relative = ctypes.WinDLL("ntdll").NtOpenFile
    open_relative.argtypes = (ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
                              ctypes.POINTER(ObjectAttributes), ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG)
    open_relative.restype = wintypes.LONG

    share_read_write = 3  # Holding each directory without FILE_SHARE_DELETE blocks renames.
    traverse = 0x20  # FILE_TRAVERSE
    synchronous = 0x20  # FILE_SYNCHRONOUS_IO_NONALERT
    synchronize = 0x100000  # SYNCHRONIZE access is required for synchronous opens.
    case_insensitive = 0x40  # OBJ_CASE_INSENSITIVE

    def open_child(parent, part, pending):
        # The byte length excludes the NUL terminator and counts UTF-16 code units.
        if len(part) > 255 or ":" in part:  # NTFS alternate streams
            raise OSError
        length = len(part.encode("utf-16-le"))
        if length > 510:
            raise OSError
        buffer = ctypes.create_unicode_buffer(part, length // 2 + 1)
        name = UnicodeString(length, length + 2, ctypes.cast(buffer, wintypes.LPWSTR))
        attrs = ObjectAttributes(ctypes.sizeof(ObjectAttributes), parent, ctypes.pointer(name),
                                 case_insensitive, None, None)
        status_block = (ctypes.c_void_p * 2)()
        handle = wintypes.HANDLE()
        # A single component relative to a held directory. Open its reparse point
        # itself and deny writes and deletes while determining its type.
        data_access = traverse if pending else (0 if metadata_only else 1)
        access = 0x80 | data_access | synchronize  # FILE_READ_ATTRIBUTES plus data or traverse
        status = open_relative(ctypes.byref(handle), access, ctypes.byref(attrs), status_block,
                               1, 0x200000 | synchronous)  # FILE_OPEN_REPARSE_POINT, FILE_SHARE_READ
        if (status & 0xFFFFFFFF) in (0xC000000F, 0xC0000034):  # NO_SUCH_FILE or OBJECT_NAME_NOT_FOUND
            walk.missing(pending)
        if status != 0:
            raise OSError
        return handle.value

    with ExitStack() as stack:
        crt_handle = None

        def close_native(handle):
            if handle != crt_handle:
                close(handle)

        def open_anchor(target):
            # Only use a share root if it is already the checkout's filesystem root.
            if (target.anchor.startswith(("\\\\?\\", "\\\\.\\"))
                    or os.path.normcase(target.anchor) != os.path.normcase(checkout.anchor) and len(target.drive) != 2):
                raise OSError
            handle = create(target.anchor, traverse, share_read_write, None, 3, 0x02000000, None)
            if handle == ctypes.c_void_p(-1).value:
                raise OSError
            return _own(stack, close, handle)

        def entry(parent, name, pending):
            handle = _own(stack, close_native, open_child(parent, name, pending))
            hops = walk.hops
            try:
                target = _windows_alias_target(kernel, attributes, handle, walk, not pending)
            except OSError:
                walk.verification_failed |= walk.hops != hops
                raise
            return handle, target

        handle = walk.locate(path, open_anchor, entry)
        identity = _windows_file_identity(attributes, handle, walk)
        fd = None
        if not metadata_only:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
            crt_handle = handle  # The CRT owns the handle after a successful transfer.
            _own(stack, os.close, fd)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError
        yield fd, identity, lambda: None


def _agreed_parent(path, checkout, opened, walk, measured):
    try:
        resolved = Path(os.path.realpath(path.parent))
        try:
            with opened(resolved / path.name, checkout, _MarkerWalk(), metadata_only=True) as (_, visible, verify):
                verify()
        except _MarkerMissing:
            visible = None
        if visible != measured:
            raise OSError
        return resolved
    except (AttributeError, ImportError, OSError, RuntimeError, ValueError):
        walk.verification_failed = True
        raise


def read_marker(path: Path, *, checkout: Path, missing_ok: bool = False,
                first_look: os.stat_result | None = None) -> tuple[bytes | None, Path]:
    """Return capped marker bytes and their agreed parent, with None for optional absence.

    With ``first_look`` the bytes come from that file only. A path that leads to another file
    for the moment of the read is refused, also when it leads back afterwards.
    """
    walk = _MarkerWalk()
    try:
        if not descriptor_supported() or not path.is_absolute() or path.name in ("", ".."):
            raise OSError
        opened = _windows_marker if os.name == "nt" else _posix_marker
        try:
            with opened(path, checkout, walk) as (fd, measured, verify):
                if first_look is not None and not os.path.samestat(os.fstat(fd), first_look):
                    walk.verification_failed = True
                    raise OSError
                raw = bytearray()
                while len(raw) <= MAX_PATH_BYTES:
                    chunk = os.read(fd, MAX_PATH_BYTES + 1 - len(raw))
                    if not chunk:
                        break
                    raw.extend(chunk)
                verify()
                return bytes(raw), _agreed_parent(path, checkout, opened, walk, measured)
        except _MarkerMissing:
            if not missing_ok:
                raise
            return None, _agreed_parent(path, checkout, opened, walk, None)
    except (AttributeError, ImportError, OSError, RuntimeError, ValueError):
        raise GitError("Git metadata path is unavailable.", code="git_path_unavailable",
                       marker_alias=walk.leaf_alias or walk.verification_failed, marker_file_seen=walk.file_seen,
                       marker_parent=walk.parent,
                       git_path_source={".git": "gitfile", "commondir": "commondir"}.get(path.name, "query")) from None


def path_text(out, *, gitfile=False, record=False):
    """Decode a Git path using the framing for its source.

    Strip trailing CR/LF from selecting records and require one nonempty path
    line, even on Git versions that accept embedded breaks as path bytes.
    Command output loses only one final LF and can contain newlines or be
    empty. None retains the query's unavailable answer.
    """
    if out is None:
        return None
    source = "gitfile" if gitfile else "commondir" if record else "query"
    if len(out) > MAX_PATH_BYTES:
        raise GitError("Git path output exceeds its byte limit.", code="git_path_limit", git_path_source=source)
    record = record or gitfile
    if record:
        out = out.rstrip(b"\r\n")
    elif out.endswith(b"\n"):
        out = out[:-1]
    if gitfile:
        if not out.startswith(b"gitdir: "):
            raise GitError("Git path framing is invalid.", code="git_path_invalid", git_path_source=source)
        out = out[8:]
    if not record and b"\0" in out:
        raise GitError("Git path framing is invalid.", code="git_path_invalid", git_path_source=source)
    try:
        value = out.decode(sys.getfilesystemencoding(), "strict")
    except UnicodeError:
        raise GitError("Git path is not decodable.", code="git_path_encoding", git_path_source=source) from None
    if record and (not value or any(char in value for char in "\0\n\r")):
        raise GitError("Git path record must contain one nonempty line.", code="git_path_record_invalid",
                       git_path_source=source)
    return value
