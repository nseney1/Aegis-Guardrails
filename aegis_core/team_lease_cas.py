"""Compare and swap a lease ref, including a lost Git acknowledgement."""
from __future__ import annotations

from pathlib import Path
from typing import Optional, Tuple

from aegis_core import gitsafe

__all__ = ["compare_and_swap"]


def compare_and_swap(root: Path, ref: str, new: Optional[str], old: Optional[str]) -> Tuple[bool, Optional[str]]:
    """Swap ``ref`` from ``old`` to ``new`` (None: absent). (True, new) when the ref holds
    ``new`` afterwards, whether or not git acknowledged it; (False, current) when it holds
    something else. Raises GitError when git failed and the ref does not hold ``new``."""
    try:
        gitsafe.update_ref(root, ref, new, old)
    except gitsafe.RefConflict as exc:
        return exc.current == new, exc.current
    except gitsafe.RefNameError:
        raise
    except gitsafe.GitError:
        if gitsafe.read_ref(root, ref) == new:  # the write landed; its acknowledgement was lost
            return True, new
        raise
    return True, new
