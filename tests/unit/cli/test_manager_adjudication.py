"""The installed owner-side module has a fixed refusal and JSON output surface."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shlex
import shutil
import sys

from packaging.version import InvalidVersion, Version
import pytest

from aegis_cli import manager_adjudication as cli
from aegis_core.diagnostic_messages import guidance_value
from aegis_core.manager import ManagerService
from tests.conftest import REPO_ROOT, run
from tests.helpers_humangate import Home, signing_ok
from tests.helpers_manager import git, manager_root, prepare


def command(*args, env=None):
    return run([sys.executable, "-m", "aegis_cli.manager_adjudication", *args], env=env, timeout=25)


def test_missing_anchor_and_argument_errors_do_not_reflect_input():
    config = ["--config", "private-config", "--config-digest", "private-digest"]
    for anchor in ([], ["--anchor", "malformed-private-anchor"]):
        refused = command("verify", *config, *anchor)
        assert refused.returncode == 1
        assert refused.stdout == ""
        assert json.loads(refused.stderr) == {
            "status": "refused", "reason": "missing_anchor",
            "next_action": "Pass the full commit ID of the accepted signed adjudication to --anchor "
                           "and make its chain available in the control repository.",
        }

    for args in (["invalid-private-input"], ["prepare", *config],
                 ["verify", *config, "--anchor"], ["verify", *config, "--unexpected-private-option"]):
        malformed = command(*args)
        assert malformed.returncode == 2
        assert malformed.stdout == ""
        assert json.loads(malformed.stderr) == {
            "status": "refused", "reason": "invalid_arguments",
            "next_action": "Run prepare --help or verify --help to check the required operands.",
        }

    other = command("verify", *config, "--anchor", "a" * 40)
    assert other.returncode == 1 and other.stdout == ""
    assert other.stderr == '{"reason": "invalid_config_digest", "status": "refused"}\n'


def _require_success(result, operation):
    if result.returncode != 0:
        detail = guidance_value(result.stderr or result.stdout, 1000, prose=True)
        pytest.fail(f"{operation} exited {result.returncode}. {detail}", pytrace=False)


def _imports_installed_adjudication(python, checkout, cwd, env):
    probe = run([str(python), "-I", "-B", "-c",
                 "import importlib.util, json, sysconfig\n"
                 "if (importlib.util.find_spec('aegis_cli') is not None and "
                 "importlib.util.find_spec('aegis_cli.manager_adjudication') is not None):\n"
                 "    from aegis_cli import manager_adjudication\n"
                 "    print(json.dumps([manager_adjudication.__file__, sysconfig.get_path('purelib')]))\n"
                 "else:\n"
                 "    print('null')"],
                cwd=cwd, env=env, timeout=30)
    _require_success(probe, "Isolated import probe")
    if probe.stdout == "null\n":
        return False
    if len(probe.stdout) > 4096:
        pytest.fail("Isolated import probe returned oversized metadata", pytrace=False)
    try:
        paths = json.loads(probe.stdout)
    except json.JSONDecodeError:
        pytest.fail("Isolated import probe returned malformed metadata", pytrace=False)
    if not (type(paths) is list and len(paths) == 2
            and all(type(path) is str and Path(path).is_absolute() for path in paths)):
        pytest.fail("Isolated import probe returned invalid paths", pytrace=False)
    origin, purelib = (Path(path).resolve() for path in paths)
    return origin.is_relative_to(purelib) and not origin.is_relative_to(checkout)


def _build_adjudication_wheel(checkout, scratch, cwd):
    for builder in dict.fromkeys((sys.executable, getattr(sys, "_base_executable", sys.executable))):
        probe = run([builder, "-I", "-B", "-c",
                     "from importlib.util import find_spec\n"
                     "if any(find_spec(name) is None for name in ('setuptools', 'wheel', 'ensurepip')):\n"
                     "    print('unavailable')\n"
                     "else:\n"
                     "    import setuptools, wheel, ensurepip\n"
                     "    print(setuptools.__version__)"],
                    cwd=cwd, timeout=30)
        _require_success(probe, "Offline wheel backend probe")
        if probe.stdout == "unavailable\n":
            continue
        if len(probe.stdout) > 257 or not probe.stdout.endswith("\n") or probe.stdout.count("\n") != 1:
            pytest.fail("Offline wheel backend probe returned malformed metadata", pytrace=False)
        try:
            supported = Version(probe.stdout[:-1]) >= Version("68")
        except InvalidVersion:
            pytest.fail("Offline wheel backend probe returned an invalid setuptools version", pytrace=False)
        if supported:
            break
    else:
        pytest.skip("documented adjudication help needs an installed aegis_cli or setuptools>=68, wheel and "
                    "ensurepip for an offline wheel build")

    source = scratch / "source"
    source.mkdir()
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo")
    for directory in ("aegis_cli", "aegis_core", "aegis_mcp", "aegis_sdk", "rules", "skills"):
        shutil.copytree(checkout / directory, source / directory, ignore=ignore)
    for name in ("pyproject.toml", "MANIFEST.in", "README.md", "LICENSE", "NOTICE", "Makefile"):
        shutil.copyfile(checkout / name, source / name)

    built = run([builder, "-I", "-B", "-c", "from setuptools.build_meta import build_wheel; build_wheel('dist')"],
                cwd=source, timeout=180)
    _require_success(built, "Offline adjudication wheel build")
    wheel, = (source / "dist").glob("*.whl")
    venv = scratch / "reviewed-venv"
    created = run([builder, "-I", "-B", "-m", "venv", str(venv)], cwd=cwd, timeout=90)
    _require_success(created, "Adjudication wheel venv creation")
    python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    installed = run([str(python), "-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check",
                     "install", "--no-index", "--no-deps", "--no-compile", "--no-cache-dir", str(wheel)],
                    cwd=cwd, env={"PIP_CONFIG_FILE": os.devnull}, timeout=60)
    _require_success(installed, "Offline adjudication wheel install")
    return python


def _adjudication_recipe_blocks(guide, language):
    return [block.split("\n```", 1)[0] for block in guide.split(f"\n```{language}\n")[1:]]


@pytest.mark.parametrize("language", ["sh", "powershell"])
def test_documented_adjudication_recipes_preserve_shell_argv(language, tmp_path):
    guide = (Path(REPO_ROOT) / "docs" / "manager-adjudication.md").read_text(encoding="utf-8")
    recipes = {shell: _adjudication_recipe_blocks(guide, shell) for shell in ("sh", "powershell")}
    for shell, blocks in recipes.items():
        assert len(blocks) == 3, f"{shell} needs help, prepare and verify recipe blocks"

    if language == "sh":
        if os.name == "nt":
            pytest.skip("the POSIX recipes run on a POSIX host")
        shell = shutil.which("sh")
        template = "/absolute/path/to/reviewed-venv/bin/python"
    else:
        shell = shutil.which("pwsh") or shutil.which("powershell")
        template = r"C:\Aegis Review\reviewed-venv\Scripts\python.exe"
    if shell is None:
        pytest.skip(f"{language} is unavailable")

    # An isolated venv records the arguments the documented command received.
    venv = tmp_path / "reviewed  venv"
    created = run([sys.executable, "-I", "-m", "venv", "--without-pip", str(venv)], cwd=tmp_path, timeout=60)
    _require_success(created, "Recipe probe venv creation")
    python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    queried = run([str(python), "-I", "-c", 'import json, sysconfig; print(json.dumps(sysconfig.get_path("purelib")))'],
                  cwd=tmp_path, timeout=30)
    _require_success(queried, "Recipe probe package directory")
    purelib = Path(json.loads(queried.stdout))
    assert purelib.resolve().is_relative_to(venv.resolve()) and purelib.is_dir()
    package = purelib / "aegis_cli"
    package.mkdir()
    (package / "__init__.py").touch()
    (package / "manager_adjudication.py").write_text(
        "import json, sys\n"
        "print(json.dumps([sys.executable, sys.flags.isolated, sys.argv[1:]]))\n",
        encoding="utf-8",
    )
    env = {
        "MANAGER_CONFIG": str(tmp_path / "registered  manager config.json"),
        "MANAGER_CONFIG_SHA256": "a" * 64,
        "REVIEWED_MANIFEST_COMMIT": "b" * 40,
        "ACCEPTED_ADJUDICATION_COMMIT": "c" * 40,
    }
    config = ["--config", env["MANAGER_CONFIG"], "--config-digest", env["MANAGER_CONFIG_SHA256"]]
    expected = (
        [["prepare", "--help"], ["verify", "--help"]],
        [["prepare", *config, "--manifest", env["REVIEWED_MANIFEST_COMMIT"]]],
        [["verify", *config, "--anchor", env["ACCEPTED_ADJUDICATION_COMMIT"]]],
    )

    for index, (recipe, expected_args) in enumerate(zip(recipes[language], expected)):
        assert template in recipe
        if language == "sh":
            script = tmp_path / f"recipe-{index}.sh"
            path = "".join("\\" + char if char in '\\"$`' else char for char in str(python))
            script.write_text(recipe.replace(template, path) + "\n", encoding="utf-8")
            argv = [shell, "-e", str(script)]
        else:
            script = tmp_path / f"recipe-{index}.ps1"
            path = str(python).replace("'", "''")
            # Windows PowerShell recognizes UTF-8 script files by the BOM.
            script.write_text("$ErrorActionPreference = 'Stop'\n" + recipe.replace(template, path)
                              + "\nexit $LASTEXITCODE\n", encoding="utf-8-sig")
            argv = [shell, "-NoProfile", "-NonInteractive", "-File", str(script)]
        result = run(argv, cwd=tmp_path, env=env, timeout=30)
        _require_success(result, f"Documented {language} recipe {index + 1}")
        assert result.stderr == ""
        assert [json.loads(line) for line in result.stdout.splitlines()] == [
            [str(python), 1, args] for args in expected_args
        ]


def test_documented_adjudication_help_uses_installed_wheel(tmp_path):
    checkout = Path(REPO_ROOT).resolve()
    caller = tmp_path.resolve() / "caller"
    assert not caller.is_relative_to(checkout)
    caller.mkdir()
    shadow = caller / "aegis_cli"
    shadow.mkdir()
    marker = shadow / "imported"
    (shadow / "__init__.py").write_text(
        "from pathlib import Path\n"
        "Path(__file__).with_name('imported').touch()\n"
        "raise RuntimeError('adjudication help imported the shadow package')\n",
        encoding="utf-8",
    )
    env = {"PYTHONPATH": str(caller)}

    invoked = Path(sys.executable).absolute()
    # Resolving a venv symlink can lose its installed packages.
    for python in dict.fromkeys((invoked.resolve(), invoked)):
        if _imports_installed_adjudication(python, checkout, caller, env):
            break
    else:
        python = _build_adjudication_wheel(checkout, tmp_path.resolve(), caller)
        assert _imports_installed_adjudication(python, checkout, caller, env)

    guide = (checkout / "docs" / "manager-adjudication.md").read_text(encoding="utf-8")
    help_block = _adjudication_recipe_blocks(guide, "sh")[0]
    examples = [shlex.split(line) for line in help_block.splitlines()
                if "aegis_cli.manager_adjudication" in line and line.endswith(" --help")]
    assert len(examples) == 2 and {example[-2] for example in examples} == {"prepare", "verify"}
    for verb, option, meaning in (
        ("prepare", "--manifest", "Full ID of the control commit containing the reviewed adjudication manifest."),
        ("verify", "--anchor", "Full commit ID of the accepted signed adjudication."),
    ):
        example = next(args for args in examples if args[-2] == verb)
        template, *args = example
        assert PurePosixPath(template).is_absolute()
        assert args[-4:] == ["-m", "aegis_cli.manager_adjudication", verb, "--help"]
        assert args[:-4] in ([], ["-I"])
        helped = run([str(python), *args], cwd=caller, env=env, timeout=30)
        _require_success(helped, f"Documented {verb} help")
        assert args[:-4] == ["-I"]
        assert helped.returncode == 0 and helped.stderr == ""
        help_text = " ".join(helped.stdout.split())
        assert f"aegis_cli.manager_adjudication {verb}" in help_text
        assert option in help_text and meaning in help_text
        assert "Path to the registered manager config." in help_text
        assert "Owner-pinned SHA-256 digest of the exact config bytes." in help_text
    assert not marker.exists()


def sign(env, owner_home, trailer):
    signed = run(["git", "-c", "user.name=Owner", "-c", "user.email=owner@example.invalid",
                  "-c", "gpg.format=ssh", "-c", "user.signingkey=" + str(env["key"]),
                  "commit", "--allow-empty", "--no-verify", "-S", "-qm", "Owner review\n\n" + trailer],
                 cwd=env["control"], env=owner_home, timeout=10)
    assert signed.returncode == 0, signed.stderr
    return git(env["control"], "rev-parse", "HEAD")


def test_owner_prepares_and_verifies_through_module_command(manager_root):
    if not signing_ok():
        pytest.skip("needs Git SSH commit signing")
    owner_home = Home(manager_root / "owner-home").env
    env = prepare(manager_root)
    service = ManagerService(env["config"])
    candidate = service.candidate(env["revision"])
    approval = {"statement": candidate["approval_statement"],
                "commit": sign(env, owner_home, candidate["required_trailer"])}
    service.activate(env["revision"], None, approval)
    decision = service.scan("handoff", env["context"])
    rule = decision["rules"][0]
    episode = "ghp_" + "a" * 36
    signed_head = service.status()["audit_head"]
    label = {"schema": "aegis.manager-label/v2", "workspace_id": decision["workspace_id"],
             "audit_head": signed_head,
             "decision_refs": [decision["decision_ref"]], "episode_id": episode, "rule_id": rule["id"],
             "rule_revision": rule["revision"], "assessment": "helpful", "evidence_digest": "e" * 64,
             "previous_anchor": None, "predecessor": None}
    path = env["control"] / "adjudication" / "label.json"
    path.parent.mkdir()
    pin = hashlib.sha256(env["config"].read_bytes()).hexdigest()
    config = ["--config", str(env["config"]), "--config-digest", pin]

    missing_anchor = "f" * len(env["revision"])
    path.write_text(json.dumps({**label, "previous_anchor": missing_anchor}), encoding="utf-8")
    git(env["control"], "add", "adjudication/label.json")
    git(env["control"], "commit", "-qm", "Label with unavailable predecessor")
    incomplete = git(env["control"], "rev-parse", "HEAD")
    refused = command("prepare", *config, "--manifest", incomplete, env=owner_home)
    assert refused.returncode == 1 and refused.stdout == ""
    assert json.loads(refused.stderr) == {
        "status": "refused", "reason": "missing_anchor",
        "next_action": "Check previous_anchor in the reviewed manifest and make the accepted chain "
                       "available in the control repository.",
    }

    path.write_text(json.dumps(label), encoding="utf-8")
    git(env["control"], "add", "adjudication/label.json")
    git(env["control"], "commit", "-qm", "Reviewed label")
    revision = git(env["control"], "rev-parse", "HEAD")
    tail = service.scan("checkpoint", env["context"])
    prepared = command("prepare", *config, "--manifest", revision, env=owner_home)
    assert prepared.returncode == 0, prepared.stderr
    assert prepared.stderr == ""
    payload = json.loads(prepared.stdout)
    assert payload["statement"]["audit_head"] == signed_head
    assert payload["statement"]["schema"] == "aegis.manager-adjudication/v2"
    trailer = payload["required_trailer"]
    anchor = sign(env, owner_home, trailer)
    refused = command("verify", *config, "--anchor", missing_anchor, env=owner_home)
    assert refused.returncode == 1 and refused.stdout == ""
    assert json.loads(refused.stderr) == {
        "status": "refused", "reason": "missing_anchor",
        "next_action": "Pass the full commit ID of the accepted signed adjudication to --anchor "
                       "and make its chain available in the control repository.",
    }
    verified = command("verify", *config, "--anchor", anchor, env=owner_home)
    assert verified.returncode == 0, verified.stderr
    assert verified.stderr == ""
    assert episode not in verified.stdout
    projection = json.loads(verified.stdout)
    assert projection["schema"] == "aegis.manager-fitness/v2"
    assert projection["signed_audit_head"] == signed_head != projection["audit_head"]
    assert projection["by_revision"] == [
        {"rule_id": rule["id"], "rule_revision": rule["revision"], "tp": 1, "fp": 0,
         "unresolved": 0, "eligible": 1},
    ]
    assert projection["decisions"] == [{
        "workspace_id": decision["workspace_id"], "activation_ref": decision["activation_ref"],
        "decision_ref": decision["decision_ref"], "action": "handoff", "member_id": env["context"]["member_id"],
        "worktree_id": env["context"]["worktree_id"], "rule_id": rule["id"], "rule_revision": rule["revision"],
        "verdict": "tp", "episode_id": "[redacted-episode-1]", "adjudication_ref": payload["statement_digest"],
    }]
    assert projection["by_action"] == [
        {"action": "handoff", "tp": 1, "fp": 0, "unresolved": 0, "eligible": 1, "covered": 1},
    ]
    assert [item["decision_ref"] for item in projection["unsigned_tail"]["decisions"]] == [tail["decision_ref"]]
    assert projection["unsigned_tail"]["opportunities"] == []
    assert projection["unsigned_tail"]["by_revision"] == []
    assert projection["unsigned_tail"]["by_action"] == [
        {"action": "checkpoint", "tp": 0, "fp": 0, "unresolved": 0, "eligible": 0, "covered": 0},
    ]
    assert command("verify", *config, "--anchor", anchor, env=owner_home).stdout == verified.stdout

    audit = env["store"] / "audit.jsonl"
    intact = audit.read_bytes()
    audit.write_bytes(b"".join(intact.splitlines(keepends=True)[:2]))
    try:
        refused = command("verify", *config, "--anchor", anchor, env=owner_home)
        assert refused.returncode == 1 and refused.stdout == ""
        assert json.loads(refused.stderr) == {"status": "refused", "reason": "audit_checkpoint_unavailable"}
    finally:
        audit.write_bytes(intact)
    assert command("verify", *config, "--anchor", anchor, env=owner_home).stdout == verified.stdout

    with ThreadPoolExecutor(max_workers=2) as executor:
        preparing = executor.submit(command, "prepare", *config, "--manifest", revision, env=owner_home)
        verifying = executor.submit(command, "verify", *config, "--anchor", anchor, env=owner_home)
        for future, initial in ((preparing, prepared), (verifying, verified)):
            retried = future.result(timeout=30)
            assert (retried.returncode, retried.stdout, retried.stderr) == (
                initial.returncode, initial.stdout, initial.stderr,
            )


def test_cli_clips_redacted_fields_at_complete_marker_boundaries(monkeypatch, capsys):
    text = "://a:b@ " * 9
    monkeypatch.setattr(cli, "verify", lambda *_: {"decisions": [{"decision_ref": text}]})
    assert cli.main(["verify", "--config", "owner", "--config-digest", "x", "--anchor", "y"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    value = json.loads(captured.out)["decisions"][0]["decision_ref"]
    assert value == "://a:[REDACTED]@ " * 7


def test_cli_assigns_report_local_ordinals_to_redacted_episodes(monkeypatch, capsys):
    first = "ghp_" + "a" * 36
    second = "ghp_" + "b" * 36
    containing = "retry" + first
    partial = first + ".review"
    ordinary = "redacted-episode-1"
    episodes = (containing, first, ordinary, second, first, containing, partial, None)
    report = {
        "workspace_id": "team" + containing,
        "decisions": [{"episode_id": episode} for episode in episodes],
        "unsigned_tail": {"opportunities": [{"episode_id": None, "member_id": first,
                                             "worktree_id": "tail" + second}]},
    }
    monkeypatch.setattr(cli, "verify", lambda *_: report)
    args = ["verify", "--config", "owner", "--config-digest", "x", "--anchor", "y"]

    assert cli.main(args) == 0
    initial = capsys.readouterr()
    assert initial.err == ""
    assert not any(episode in initial.out for episode in (first, second, containing, partial))
    rendered = json.loads(initial.out)
    assert rendered["workspace_id"] == "[REDACTED]"
    assert [row["episode_id"] for row in rendered["decisions"]] == [
        "[redacted-episode-1]", "[redacted-episode-2]", ordinary, "[redacted-episode-3]",
        "[redacted-episode-2]", "[redacted-episode-1]", "[redacted-episode-4]", None,
    ]
    assert rendered["unsigned_tail"] == {"opportunities": [
        {"episode_id": None, "member_id": "ghp_REDACTED", "worktree_id": "[REDACTED]"},
    ]}

    assert cli.main(args) == 0
    assert capsys.readouterr() == initial

    report["decisions"] = [{"episode_id": second}, {"episode_id": containing}, {"episode_id": first}]
    assert cli.main(args) == 0
    fresh = capsys.readouterr()
    assert fresh.err == ""
    assert [row["episode_id"] for row in json.loads(fresh.out)["decisions"]] == [
        "[redacted-episode-1]", "[redacted-episode-2]", "[redacted-episode-3]",
    ]


@pytest.mark.parametrize("case", ["partial", "crossing", "self_overlap", "adjacent", "interacting", "composite"])
def test_cli_masks_fields_containing_private_episodes(monkeypatch, capsys, case):
    private = "ghp_" + "a" * 20
    remainder = "b" * 16
    partial = private + ".xoxb-" + "c" * 10
    crossing = "retry-context-lead" + private
    repeated = "q." + private + ".q"
    shared = "xoxb-abcd-sk-_" + "c" * 20
    value, episodes = {
        "partial": ("x" + partial + "extra.xoxb-" + "d" * 10 + ".z", [partial]),
        "crossing": ("x" + crossing + remainder + ".end", [crossing, private + remainder, private]),
        "self_overlap": ("x" + repeated + "." + private + ".q.end", [repeated]),
        "adjacent": ("x" + private + private + ".end", [private]),
        "interacting": (shared + "." + private, [private]),
        "composite": (partial, [partial]),
    }[case]
    assert len(value) <= 64
    context = dict.fromkeys(("workspace_id", "member_id", "worktree_id"), value)
    rule = {"rule_id": value}
    report = {
        "workspace_id": value,
        "decisions": [{**context, **rule, "episode_id": episode} for episode in episodes],
        "by_revision": [{**rule, "eligible": 1}],
        "unsigned_tail": {
            "decisions": [context, {**context, "member_id": "aegis", "worktree_id": shared}],
            "opportunities": [{**context, **rule, "episode_id": None}],
            "by_revision": [{**rule, "eligible": 1}],
        },
    }
    monkeypatch.setattr(cli, "verify", lambda *_: report)
    args = ["verify", "--config", "owner", "--config-digest", "x", "--anchor", "y"]

    assert cli.main(args) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    shown = dict.fromkeys(context, "[REDACTED]")
    shown_rule = {"rule_id": "[REDACTED]"}
    assert json.loads(captured.out) == {
        "workspace_id": "[REDACTED]",
        "decisions": [{**shown, **shown_rule, "episode_id": f"[redacted-episode-{index}]"}
                      for index in range(1, len(episodes) + 1)],
        "by_revision": [{**shown_rule, "eligible": 1}],
        "unsigned_tail": {
            "decisions": [shown, {**shown, "member_id": "aegis", "worktree_id": "[REDACTED_TOKEN]"}],
            "opportunities": [{**shown, **shown_rule, "episode_id": None}],
            "by_revision": [{**shown_rule, "eligible": 1}],
        },
    }
    assert not any(secret in captured.out for secret in (*episodes, private, remainder, "abcd"))
