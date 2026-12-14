"""Share read-only ASTs for exact source bytes within a pytest worker."""

import ast
from collections import OrderedDict
import hashlib
from threading import Lock

# A source file includes syntax around fixtures that exceed the 1 MiB literal limit.
_MAX_SOURCE_BYTES = 2 * 1024 * 1024
_MAX_CACHED_BYTES = 8 * 1024 * 1024
_MAX_CACHE_ENTRIES = 512


class CensusSourceCache:
    def __init__(self, *, max_entries=_MAX_CACHE_ENTRIES):
        if type(max_entries) is not int or not 0 <= max_entries <= _MAX_CACHE_ENTRIES:
            raise ValueError("process census: invalid source cache entry limit")
        self._max_entries = max_entries
        self._bytes = 0
        self._entries = OrderedDict()
        self._lock = Lock()

    def read(self, path, filename):
        """Read current bytes each time and return a tree callers must treat as read-only."""
        path = path.absolute()
        with path.open("rb") as stream:
            data = stream.read(_MAX_SOURCE_BYTES + 1)
        size = len(data)
        if size > _MAX_SOURCE_BYTES:
            raise ValueError("process census: source file size limit")
        key = path, hashlib.sha256(data).digest()
        with self._lock:
            if key in self._entries:
                self._entries.move_to_end(key)
                return self._entries[key][0]
            # Match UTF-8 text mode's universal newlines, after hashing raw bytes.
            source = data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
            tree = ast.parse(source, filename=filename)
            tree.census_source = source
            tree.census_nodes = tuple(ast.walk(tree))
            if self._max_entries:
                while len(self._entries) >= self._max_entries or self._bytes + size > _MAX_CACHED_BYTES:
                    _, (_, evicted_size) = self._entries.popitem(last=False)
                    self._bytes -= evicted_size
                self._entries[key] = tree, size
                self._bytes += size
            return tree


# Pytest workers load this module once. Direct script use is bounded the same way.
CENSUS_SOURCES = CensusSourceCache()
