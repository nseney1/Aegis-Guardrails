"""Bounded exact-ref reads for recorded lease branches."""
from pathlib import Path
from typing import Any, Optional

from aegis_core import gitsafe

__all__ = ["read_branch_ref"]


def read_branch_ref(root: Any, ref: str, *, limit: int) -> Optional[str]:
    """Read one branch ref, with legacy labels contributing no evidence."""
    try:
        with gitsafe.custody(scratch=Path(root).absolute().anchor, stdout_limit=limit):
            return gitsafe.read_ref(root, ref)
    except gitsafe.RefNameError:
        return None
    except gitsafe.GitError:
        raise gitsafe.GitError("branch evidence unavailable", code="git_failed") from None
