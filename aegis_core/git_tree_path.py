"""Native byte grammar for repository-relative Git tree paths."""
import os
import re
from typing import List, Optional

__all__ = ["MAX_PATH_BYTES", "tree_path_components"]

MAX_PATH_BYTES = 4096


# Characters that HFS+ leaves out when it compares names.
_IGNORED = re.compile("[\u200c-\u200f\u202a-\u202e\u206a-\u206f\ufeff]")


def _names_metadata(part: bytes) -> bool:
    """Whether a file system may open the .git directory under this name, by the rules of Git itself."""
    name = _IGNORED.sub("", part.decode("utf-8", "replace")).split(":")[0].rstrip(". ").lower()
    return name in (".git", "git~1")


def tree_path_components(raw: bytes) -> Optional[List[bytes]]:
    """Split a bounded native path, or return None for a forbidden component."""
    if not raw or len(raw) > MAX_PATH_BYTES:
        return None
    parts = raw.split(b"/")
    if any(part in (b"", b".", b"..") or _names_metadata(part) or b"\0" in part
           or (os.name == "nt" and (b"\\" in part or b":" in part)) for part in parts):
        return None
    return parts
