"""Share read-only ASTs for exact source bytes within a pytest worker."""

import ast
from collections import OrderedDict
import hashlib
from threading import Lock

# A source file includes syntax around fixtures that exceed the 1 MiB literal limit.
_MAX_SOURCE_BYTES = 2 * 1024 * 1024
_MAX_CACHED_BYTES = 8 * 1024 * 1024
_MAX_CACHE_ENTRIES = 512


class _TrackedSource(str):
    """Normalized text with the identity and size of the raw bytes read."""


def _parse_tree(source, filename):
    tree = ast.parse(source, filename=filename)
    tree.census_source = source
    tree.census_nodes = tuple(ast.walk(tree))
    return tree


class CensusSourceCache:
    def __init__(self, *, max_entries=_MAX_CACHE_ENTRIES):
        if type(max_entries) is not int or not 0 <= max_entries <= _MAX_CACHE_ENTRIES:
            raise ValueError("process census: invalid source cache entry limit")
        self._max_entries = max_entries
        self._bytes = 0
        self._entries = OrderedDict()
        self._lock = Lock()

    @staticmethod
    def snapshot(path, *, allow_oversize=False):
        """Read exact tracked bytes once and preserve text mode's universal newlines."""
        with path.open("rb") as stream:
            data = stream.read(-1 if allow_oversize else _MAX_SOURCE_BYTES + 1)
        size = len(data)
        if size > _MAX_SOURCE_BYTES and not allow_oversize:
            raise ValueError("process census: source file size limit")
        source = _TrackedSource(data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n"))
        source.raw_size = size
        source.key = (path.absolute(), hashlib.sha256(data).digest()) if size <= _MAX_SOURCE_BYTES else None
        return source

    def read(self, path, filename, *, allow_oversize=False):
        """Read current bytes and return a tree callers must treat as read-only."""
        return self.parse(self.snapshot(path, allow_oversize=allow_oversize), filename)

    def parse(self, source, filename="<unknown>"):
        """Parse a tracked snapshot or a text fragment under its own identity."""
        if not self._max_entries:
            return _parse_tree(source, filename)
        if isinstance(source, _TrackedSource):
            key, size = source.key, source.raw_size
        elif isinstance(source, str) and len(source) <= _MAX_SOURCE_BYTES:
            data = source.encode("utf-8", "surrogatepass")
            size = len(data)
            key = (filename, hashlib.sha256(data).digest()) if size <= _MAX_SOURCE_BYTES else None
        else:
            key = None
        if key is None:
            return _parse_tree(source, filename)

        with self._lock:
            if key in self._entries:
                self._entries.move_to_end(key)
                return self._entries[key][0]
            tree = _parse_tree(source, filename)
            while len(self._entries) >= self._max_entries or self._bytes + size > _MAX_CACHED_BYTES:
                _, (_, evicted_size) = self._entries.popitem(last=False)
                self._bytes -= evicted_size
            self._entries[key] = tree, size
            self._bytes += size
            return tree


# Pytest workers load this module once. Direct script use is bounded the same way.
CENSUS_SOURCES = CensusSourceCache()
