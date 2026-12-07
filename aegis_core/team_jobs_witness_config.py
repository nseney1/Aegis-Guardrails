"""Owner Git configuration for one checkout witness request."""

import os

__all__ = ("MAX_CONFIG", "OBJECT_READ_PIN_KEYS", "TRANSPORT_PINS", "apply_owner_policy")

MAX_CONFIG = 65536
_MAX_CONFIG_KEY = 256
_OWNER_HOME = ("HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "XDG_CONFIG_HOME")
_OWNER_CONFIG = ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM")
OBJECT_READ_PIN_KEYS = frozenset({"GIT_ALLOW_PROTOCOL", "GIT_NO_LAZY_FETCH", "GIT_NO_REPLACE_OBJECTS"})
TRANSPORT_PINS = (
    ("GIT_ALLOW_PROTOCOL", ""), ("GIT_NO_LAZY_FETCH", "1"),
    ("GIT_NO_REPLACE_OBJECTS", "1"), ("GIT_PROTOCOL_FROM_USER", "0"),
    ("GIT_OPTIONAL_LOCKS", "0"), ("GIT_TERMINAL_PROMPT", "0"),
)


def _owner_config(values, name, require, limit=MAX_CONFIG):
    value = values.get(name)
    require(name not in values or (type(value) is str and len(value) <= limit and "\0" not in value), "invalid_input")
    return value


def _numbered_config(values, require):
    raw = _owner_config(values, "GIT_CONFIG_COUNT", require)
    if raw is None:
        return
    require(raw.isascii() and raw.isdecimal(), "invalid_input")
    count = raw.lstrip("0") or "0"
    require(len(count) <= 2 and (size := int(count)) <= 64, "invalid_input")
    for index in range(size):
        key = _owner_config(values, "GIT_CONFIG_KEY_%d" % index, require, _MAX_CONFIG_KEY)
        value = _owner_config(values, "GIT_CONFIG_VALUE_%d" % index, require)
        yield key, value


def _owner_configs(env, require):
    pairs = list(_numbered_config(env if "GIT_CONFIG_COUNT" in env else os.environ, require))
    name = "GIT_CONFIG_PARAMETERS"
    parameters = _owner_config(env if name in env else os.environ, name, require)
    probe = {key: env[key] for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP") if key in env}
    probe.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    width = (64 - len(probe) - 1 - (parameters is not None)) // 2
    # Keep Git's numbered-then-parameters order through the replacement scope's key limit.
    for offset in range(0, len(pairs) or int(parameters is not None), width):
        batch = pairs[offset:offset + width]
        mapping = dict(probe, GIT_CONFIG_COUNT=str(len(batch)))
        for idx, (key, value) in enumerate(batch):
            if key is not None:
                mapping["GIT_CONFIG_KEY_%d" % idx] = key
            if value is not None:
                mapping["GIT_CONFIG_VALUE_%d" % idx] = value
        if parameters is not None and offset + width >= len(pairs):
            mapping[name] = parameters
        yield mapping


def _owner_excludes(configs, read_rows, require):
    found = None
    # Fence at the checkout without reading its local configuration.
    args = ("--git-dir=" + os.devnull, "config", "--no-includes", "--null", "--show-scope",
            "--get-regexp", r"^(core\.excludesfile|include\.path|includeif\..*\.path)$")
    key = b"core.excludesfile"
    for mapping in configs:
        rows = read_rows(args, mapping, (MAX_CONFIG + _MAX_CONFIG_KEY) * 4 + 1)
        for scope in rows:
            record = next(rows, None)
            require(scope == b"command" and record is not None, "git_protocol")
            name, separator, value = record.partition(b"\n")
            require(name == key and separator, "git_failed")
            found = os.fsdecode(value)
            require(len(found) <= MAX_CONFIG, "invalid_input")
    return found


def apply_owner_policy(env, projection, *, read_rows, require):
    """Project the owner's config and reuse command results while the inputs match."""
    merged = {key: value for key, value in env.items() if not key.startswith("GIT_CONFIG_")}
    for name in _OWNER_HOME + _OWNER_CONFIG:
        value = _owner_config(env if name in env else os.environ, name, require)
        if value is not None:
            merged[name] = value
    configs = tuple(_owner_configs(env, require))
    if configs != projection.get("inputs"):
        projection.update(inputs=configs, excludes=_owner_excludes(configs, read_rows, require))
    excludes = projection["excludes"]
    if excludes is not None:
        merged.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="core.excludesFile", GIT_CONFIG_VALUE_0=excludes)
    merged.update(TRANSPORT_PINS)
    return merged
