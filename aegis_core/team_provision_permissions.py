# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Translate independent source grants into an ordered selection of native file tools."""

__all__ = ["READ_TOOLS", "WRITE_TOOLS", "ToolRefusal", "native_tools"]

READ_TOOLS = ["Read", "Glob", "Grep"]
WRITE_TOOLS = ["Edit", "Write"]

_NEXT = {
    "invalid_rights": "Check the role registry.",
    "invalid_tools": "Supply a nonempty tools string.",
    "unsupported_tool": "Use supported file tools.",
    "not_permitted": "Request only tools granted to this role.",
}


class ToolRefusal(ValueError):
    """A fixed diagnostic that never includes request data."""

    def __init__(self, code):
        if type(code) is not str or code not in _NEXT:
            code = "invalid_tools"
        self.reason = self.code = code
        self.next_action = _NEXT[code]
        super().__init__(code)


def native_tools(rights, requested=None, *, names=None, limit=4096):
    """Return a fresh list and the role's write grant, independent of the selection.

    Provisioning checks every spelling before permissions. Already separated
    role API names bypass CSV validation and retain a single permission refusal.
    """
    if (type(rights) is not tuple or len(rights) != 2
            or type(rights[0]) is not bool or type(rights[1]) is not bool):
        raise ToolRefusal("invalid_rights")
    if type(limit) is not int or limit <= 0:
        raise ToolRefusal("invalid_tools")
    read, write = rights
    allowed = (READ_TOOLS if read else []) + (WRITE_TOOLS if write else [])
    if names is not None:
        if requested is not None or type(names) not in (list, tuple, set, frozenset):
            raise ToolRefusal("invalid_tools")
        selected = list(names)
    elif requested is not None:
        # Accept text subclasses as provisioning does, but use the underlying
        # string for both the bound and the split, never caller overrides.
        if (not issubclass(type(requested), str) or not 0 < str.__len__(requested) <= limit
                or str.__contains__(requested, "\x00")):
            raise ToolRefusal("invalid_tools")
        selected = [name for name in str.split(requested, ",") if name]
        if any(name not in READ_TOOLS and name not in WRITE_TOOLS for name in selected):
            raise ToolRefusal("unsupported_tool")
    else:
        return allowed, write

    if any(type(name) is not str or name not in allowed for name in selected):
        raise ToolRefusal("not_permitted")
    return selected, write
