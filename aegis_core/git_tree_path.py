"""Native byte grammar for repository-relative Git tree paths."""
import os
from typing import List, Optional

__all__ = ["MAX_PATH_BYTES", "tree_path_components"]

MAX_PATH_BYTES = 4096


def tree_path_components(raw: bytes) -> Optional[List[bytes]]:
    """Split a bounded native path, or return None for a forbidden component."""
    if not raw or len(raw) > MAX_PATH_BYTES:
        return None
    parts = raw.split(b"/")
    if any(part in (b"", b".", b"..", b".git") or b"\0" in part
           or (os.name == "nt" and (b"\\" in part or b":" in part)) for part in parts):
        return None
    return parts
