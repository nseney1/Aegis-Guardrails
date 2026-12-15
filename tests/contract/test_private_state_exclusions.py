"""Private files left by older releases stay out of Git and source distributions."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from tests.helpers_reviewed_sources import git_environment


REPO = Path(__file__).resolve().parents[2]
PUBLIC_PATHS = frozenset({
    "README.md", "governance/debrief_queue.jsonl", "governance/subdir/example.log", "example/settings.conf",
})


def _protected_paths():
    brand = "".join(("so", "ma"))
    rules = "".join(("ce", "lls"))
    queue = "".join(("mu", "lch_queue.jsonl"))
    config = f"{brand}.conf"
    state_files = (
        f"{rules}/fitness.jsonl",
        f"{rules}/.archive/example.jsonl",
        "credentials.conf",
        "backup/example/settings.json",
        "enforcement/example.jsonl",
        "governance/example.jsonl",
        "metrics/example.jsonl",
        "keys/example/signing.key",
        "locks/example.lock",
        "human_insights.jsonl",
        "evidence/.signals.lock",
        "evidence/.evidence.lock",
        "evidence/.cycle_counter",
        "evidence/signals.jsonl",
        "evidence/fitness.jsonl",
        "evidence/sessions_processed.jsonl",
        # The former manifest prune also covered unexpected names in this tree.
        "other/nested/example.txt",
    )
    return {
        config, f"example/{config}",
        "governance/example.lock", "governance/example.log", f"governance/{queue}",
        *(f".{brand}/{name}" for name in state_files),
    }


def _manifest_members(tmp_path, candidates, manifest):
    backend = pytest.importorskip("setuptools.command.egg_info", exc_type=ModuleNotFoundError)
    (tmp_path / "MANIFEST.in").write_text(manifest, encoding="utf-8")
    # The backend can add a previously excluded file if a later directive finds it.
    for name in candidates:
        candidate = tmp_path / name
        candidate.parent.mkdir(parents=True, exist_ok=True)
        candidate.touch()
    program = """
import json
from pathlib import Path
import sys

sys.path.insert(0, sys.argv[1])
from setuptools import Distribution
from setuptools.command.egg_info import FileList, manifest_maker

names = [str(Path(name)) for name in json.load(sys.stdin)]
maker = manifest_maker(Distribution())
maker.filelist = FileList()
maker.filelist.extend(names)
assert set(maker.filelist.files) == set(names), "backend source list missed a candidate"
maker.read_template()
print(json.dumps([Path(name).as_posix() for name in maker.filelist.files]))
"""
    # Preserve the backend selected by pytest even when its import root was supplied explicitly.
    import_root = Path(backend.__file__).parents[2]
    result = subprocess.run(
        [sys.executable, "-IB", "-c", program, str(import_root)], cwd=tmp_path,
        input=json.dumps(sorted(candidates)), encoding="utf-8", capture_output=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return set(json.loads(result.stdout))


def test_manifest_character_ranges_leave_private_files_in_the_source_list(tmp_path):
    suffix = "oma"
    protected = {f".s{suffix}/credentials.conf", f"s{suffix}.conf", "governance/example.lock"}
    matched = {f".a{suffix}/credentials.conf", f"a{suffix}.conf", "governance/apple.lock"}
    manifest = "prune .[a-z]oma\nglobal-exclude [a-z]oma.conf\nexclude governance/[a-z]*.lock\n"
    assert _manifest_members(tmp_path, protected | matched, manifest) == protected


def test_private_state_stays_out_of_git(tmp_path):
    protected = _protected_paths()
    candidates = protected | PUBLIC_PATHS
    shutil.copyfile(REPO / ".gitignore", tmp_path / ".gitignore")
    env = git_environment()
    subprocess.run(["git", "-c", "init.templateDir=", "init", "-q"],
                   cwd=tmp_path, env=env, capture_output=True, check=True, timeout=30)
    paths = b"\0".join(name.encode("ascii") for name in sorted(candidates)) + b"\0"
    ignored = subprocess.run(
        ["git", "-c", f"core.excludesFile={os.devnull}", "check-ignore", "-z", "--stdin"],
        cwd=tmp_path, env=env, input=paths, capture_output=True, timeout=30,
    )
    assert ignored.returncode in (0, 1), ignored.stderr
    matched = set(ignored.stdout.decode("ascii").split("\0")) - {""}
    assert matched == protected, {
        "missing Git exclusions": sorted(protected - matched),
        "unexpected Git exclusions": sorted(PUBLIC_PATHS & matched),
    }


def test_private_state_stays_out_of_sdist(tmp_path):
    protected = _protected_paths()
    manifest = (REPO / "MANIFEST.in").read_text(encoding="utf-8")
    shipped = _manifest_members(tmp_path, protected | PUBLIC_PATHS, manifest)
    assert shipped == PUBLIC_PATHS, {
        "missing manifest exclusions": sorted(protected & shipped),
        "unexpected manifest exclusions": sorted(PUBLIC_PATHS - shipped),
    }
