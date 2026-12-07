"""Shared synthetic inputs for isolation plan, mount and argv tests."""

from pathlib import PurePosixPath
import stat

from aegis_core import team_host_registry
from aegis_core import team_isolation_mounts as mounts

__all__ = ["HOME", "IMAGE", "ISOLATION", "PREFIX", "PROJECT", "RUN", "SOURCE", "TABLE", "observe"]


HOME = "/owner"
RUN = "/work/run"
PROJECT = "/work/project"
SOURCE = "/source"
PREFIX = "/venv"
IMAGE = "localhost/aegis-teams@sha256:" + "a" * 64
TABLE = {host: team_host_registry.entry(host) for host in team_host_registry.TEAM_HOSTS}
ISOLATION = dict(mode="container", engine="podman", image=IMAGE, cpus=1, memory="1g", pids=64)


def observe(paths, homes, *, marker=None, protected_names=None):
    result = {}
    for path in (*paths, *homes):
        for component in (PurePosixPath(path), *PurePosixPath(path).parents):
            key = str(component)
            if key not in result:
                row = dict(device=1, inode=len(result) + 1, uid=0, gid=0,
                           mode=stat.S_IFDIR | 0o700, acl=None)
                result[key] = dict(row, after=dict(row))
    names = mounts.secret_names() if protected_names is None else protected_names
    for home in homes:
        for name in names | {".local"}:
            result[home + "/" + name] = None
    if marker is not None:
        row = dict(device=1, inode=100, uid=0, gid=0, mode=stat.S_IFREG | 0o600, acl=None)
        result[marker] = dict(row, after=dict(row))
    return result
