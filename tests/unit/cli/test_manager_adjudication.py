"""The installed owner-side module has a fixed refusal and JSON output surface."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
import zlib

from packaging.version import InvalidVersion, Version
import pytest

from aegis_cli import manager_adjudication as cli
from aegis_core.diagnostic_messages import guidance_value
from aegis_core.manager import ManagerService

# The wheel subprocess loads this file by path and needs no pytest fixtures.
if __name__ != "_aegis_adjudication_wheel_helper":
    from tests.conftest import REPO_ROOT, run
    from tests.helpers_humangate import Home, signing_ok
    from tests.helpers_manager import git, manager_root, prepare
    from tests.unit.test_licensing_layers import LICENCE_FILES, assert_wheel_licences, copy_licences
else:
    # This child deliberately runs with a shadowing tests package.
    licences = runpy.run_path(str(Path(__file__).resolve().parents[1] / "test_licensing_layers.py"))
    LICENCE_FILES = licences["LICENCE_FILES"]
    assert_wheel_licences = licences["assert_wheel_licences"]
    copy_licences = licences["copy_licences"]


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


def _run_adjudication(python, args, *, cwd, env, timeout):
    # Keep bytecode reads and writes away from the installed sources.
    with TemporaryDirectory(prefix="adjudication-pycache-", dir=cwd) as cache:
        child_env = _adjudication_child_env(Path(cache))
        child_env["PATH"] = os.environ.get("PATH", os.defpath)
        child_env.update(env)
        return _run_adjudication_child([str(python), "-B", "-X", f"pycache_prefix={cache}", *args],
                                       cwd=cwd, env=child_env, timeout=timeout)


def _adjudication_child_env(scratch):
    home, temporary = scratch / "home", scratch / "tmp"
    home.mkdir()
    temporary.mkdir()
    env = {"HOME": str(home), "USERPROFILE": str(home), "APPDATA": str(home),
           "LOCALAPPDATA": str(home), "XDG_CONFIG_HOME": str(home), "XDG_CONFIG_DIRS": str(home),
           "TMPDIR": str(temporary), "TMP": str(temporary), "TEMP": str(temporary),
           "PIP_CONFIG_FILE": os.devnull}
    if os.name == "nt" and "SystemRoot" in os.environ:
        env["SystemRoot"] = os.environ["SystemRoot"]
    return env


def _run_adjudication_child(argv, *, cwd, env, timeout):
    # The shared run helper merges an environment with the caller's.
    return subprocess.run(argv, cwd=cwd, env=env, timeout=timeout, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")


def _skip_missing_wheel_backend():
    pytest.skip("documented adjudication needs setuptools>=68, wheel and ensurepip for an offline wheel build")


def _reviewed_package_dirs():
    return (
        ("aegis_cli", "aegis_cli"),
        ("aegis_core", "aegis_core"),
        ("aegis_mcp", "aegis_mcp"),
        ("aegis_sdk", "aegis_sdk"),
        ("rules", "aegis_core/_data/rules"),
        ("skills", "aegis_core/_data/skills"),
    )


def _reviewed_wheel_sources(source):
    return {f"{install_dir}/{path.relative_to(source / copied_dir).as_posix()}": path
            for copied_dir, install_dir in _reviewed_package_dirs()
            for path in (source / copied_dir).rglob("*") if path.is_file()}


def _assemble_adjudication_wheel(checkout, scratch, cwd):
    env = _adjudication_child_env(scratch)
    for builder in dict.fromkeys((sys.executable, getattr(sys, "_base_executable", sys.executable))):
        probe = _run_adjudication_child(
            [builder, "-I", "-B", "-c",
             "from importlib.util import find_spec\n"
             "if any(find_spec(name) is None for name in ('setuptools', 'wheel', 'ensurepip')):\n"
             "    print('unavailable')\n"
             "else:\n"
             "    import setuptools, wheel, ensurepip\n"
             "    print(setuptools.__version__)"], cwd=cwd, env=env, timeout=30,
        )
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
        _skip_missing_wheel_backend()

    source = scratch / "source"
    source.mkdir()
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo")
    for directory, _ in _reviewed_package_dirs():
        shutil.copytree(checkout / directory, source / directory, ignore=ignore)
    copy_licences(checkout, source)
    for name in ("pyproject.toml", "MANIFEST.in", "README.md", "Makefile"):
        shutil.copyfile(checkout / name, source / name)

    sources = _reviewed_wheel_sources(source)
    built = _run_adjudication_child(
        [builder, "-I", "-B", "-c",
         "from setuptools import Distribution, setup\n"
         "class ReviewedDistribution(Distribution):\n"
         "    def find_config_files(self):\n"
         "        return []\n"
         "setup(distclass=ReviewedDistribution, script_name='setup.py', "
         "script_args=['bdist_wheel', '--dist-dir', 'dist'])"],
        cwd=source, env=env, timeout=180,
    )
    _require_success(built, "Offline adjudication wheel build")
    wheels = tuple((source / "dist").glob("*.whl"))
    if len(wheels) != 1:
        pytest.fail("Offline adjudication build did not produce exactly one wheel", pytrace=False)
    wheel = wheels[0]
    _verify_reviewed_wheel(wheel, sources)
    with ZipFile(wheel) as archive:
        assert_wheel_licences(archive)
    return builder, wheel, env


def _build_adjudication_wheel(checkout, scratch, cwd):
    builder, wheel, env = _assemble_adjudication_wheel(checkout, scratch, cwd)
    venv = scratch / "reviewed-venv"
    created = _run_adjudication_child([builder, "-I", "-B", "-m", "venv", str(venv)],
                                      cwd=cwd, env=env, timeout=90)
    _require_success(created, "Adjudication wheel venv creation")
    python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    installed = _run_adjudication_child(
        [str(python), "-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check",
         "install", "--no-index", "--no-deps", "--no-compile", "--no-cache-dir", str(wheel)],
        cwd=cwd, env=env, timeout=60,
    )
    _require_success(installed, "Offline adjudication wheel install")
    return python


def _wheel_matches_sources(wheel, sources):
    limit = 16 * 1024 * 1024
    if wheel.stat().st_size > limit:
        return False
    with wheel.open("rb") as stream:
        contents = stream.read(limit + 1)
    if len(contents) > limit:
        return False
    metadata_dir = "-".join(wheel.name.split("-", 2)[:2]) + ".dist-info"
    metadata = {"METADATA", "WHEEL", "RECORD", "entry_points.txt", "top_level.txt"}
    for name in LICENCE_FILES:
        metadata.update((Path(name).name, "licenses/" + name))
    seen = set()
    with ZipFile(BytesIO(contents)) as archive:
        members = archive.infolist()
        if len(members) > 4096 or sum(member.file_size for member in members) > 64 * 1024 * 1024:
            return False
        for member in members:
            name = member.filename
            if (name in seen or name != member.orig_filename or member.flag_bits & 1
                    or stat.S_ISLNK(member.external_attr >> 16)
                    or member.compress_type not in (ZIP_STORED, ZIP_DEFLATED)):
                return False
            seen.add(name)
            source = sources.get(name)
            if source is None:
                directory, _, filename = name.partition("/")
                if directory != metadata_dir or filename not in metadata:
                    return False
                continue
            if member.file_size != source.stat().st_size:
                return False
            with archive.open(member) as installed, source.open("rb") as reviewed:
                for chunk in iter(lambda: reviewed.read(65536), b""):
                    if installed.read(len(chunk)) != chunk:
                        return False
                if installed.read(1):
                    return False
    return sources.keys() <= seen


def _verify_reviewed_wheel(wheel, sources):
    try:
        if _wheel_matches_sources(wheel, sources):
            return
    except (OSError, ValueError, EOFError, BadZipFile, zlib.error):
        pass
    pytest.fail("Offline adjudication wheel differs from reviewed sources", pytrace=False)


@pytest.mark.parametrize("config_source", ["extra-config", "user-config"])
@pytest.mark.parametrize("shadow_tests_package", [False, True], ids=["clean", "shadowed"])
def test_adjudication_wheel_ignores_ambient_build_config(tmp_path, config_source, shadow_tests_package):
    stale = tmp_path / "older" / "aegis_cli"
    stale.mkdir(parents=True)
    (stale / "manager_adjudication.py").write_text("# Older reviewed build\n", encoding="utf-8")
    ambient = _adjudication_child_env(tmp_path)
    if shadow_tests_package:
        shadow = tmp_path / "installed" / "tests"
        shadow.mkdir(parents=True)
        (shadow / "__init__.py").touch()
        ambient["PYTHONPATH"] = str(shadow.parent)
    home = Path(ambient["HOME"])
    if config_source == "extra-config":
        config = home / "distutils-extra.cfg"
        ambient["DIST_EXTRA_CONFIG"] = str(config)
    else:
        config = home / ("pydistutils.cfg" if os.name == "nt" else ".pydistutils.cfg")
    config.write_text(f"[install_lib]\nbuild_dir = {stale.parent.as_posix()}\n", encoding="utf-8")

    scratch = tmp_path / "build"
    scratch.mkdir()
    checkout = Path(REPO_ROOT)
    built = _run_adjudication_child(
        [sys.executable, "-B", "-c",
         "from pathlib import Path\n"
         "import runpy, sys, pytest\n"
         "helper, checkout, scratch = map(Path, sys.argv[1:])\n"
         "namespace = runpy.run_path(str(helper), run_name='_aegis_adjudication_wheel_helper')\n"
         "try:\n"
         "    namespace['_assemble_adjudication_wheel'](checkout, scratch, scratch)\n"
         "except pytest.skip.Exception:\n"
         "    raise SystemExit(77) from None\n", str(Path(__file__).resolve()), str(checkout), str(scratch)],
        cwd=checkout, env=ambient, timeout=240,
    )
    if built.returncode == 77:
        _skip_missing_wheel_backend()
    _require_success(built, "Ambient configuration wheel build")
    wheel, = (scratch / "source" / "dist").glob("*.whl")
    with ZipFile(wheel) as archive:
        actual = archive.read("aegis_cli/manager_adjudication.py")
    assert actual == (Path(REPO_ROOT) / "aegis_cli" / "manager_adjudication.py").read_bytes()


@pytest.mark.parametrize("defect", ["changed", "missing", "extra"])
def test_adjudication_wheel_rejects_different_modules(tmp_path, defect):
    source = tmp_path / "owner.py"
    source.write_bytes(b"print('reviewed')\n")
    name = "aegis_cli/owner.py"
    wheel = tmp_path / "example-1-py3-none-any.whl"
    with ZipFile(wheel, "w") as archive:
        if defect != "missing":
            archive.writestr(name, b"print('outdated')\n" if defect == "changed" else source.read_bytes())
        if defect == "extra":
            archive.writestr("aegis_cli/extra.py", b"")
    with pytest.raises(pytest.fail.Exception, match="^Offline adjudication wheel differs from reviewed sources$"):
        _verify_reviewed_wheel(wheel, {name: source})


@pytest.fixture(scope="session")
def reviewed_adjudication_python(adjudication_recipes, tmp_path_factory):
    # Validate both recipes before the offline toolchain can skip the build.
    scratch = tmp_path_factory.mktemp("adjudication-wheel").resolve()
    return _build_adjudication_wheel(Path(REPO_ROOT).resolve(), scratch, scratch)


def _adjudication_recipe_spans(guide, language):
    spans = []
    opening = None
    for fence in re.finditer(r"(?m)^```[^\n]*$", guide):
        if opening is None:
            opening = fence
            continue
        if fence.group() != "```":
            pytest.fail(f"{language} adjudication recipe has an invalid fence", pytrace=False)
        if opening.group() == f"```{language}":
            start = opening.end() + 1
            spans.append((start, max(start, fence.start() - 1)))
        opening = None
    if opening is not None:
        pytest.fail(f"{language} adjudication recipe has an invalid fence", pytrace=False)
    return spans


def _adjudication_recipe_blocks(guide, language):
    return [guide[start:end] for start, end in _adjudication_recipe_spans(guide, language)]


def _recipe_variable(name, language):
    prefix = "$" if language == "sh" else "$env:"
    return f'"{prefix}{name}"'


def _match_adjudication_recipes(guide, language):
    spans = _adjudication_recipe_spans(guide, language)
    blocks = [guide[start:end] for start, end in spans]
    if len(blocks) != 3:
        pytest.fail(f"{language} needs help, prepare and verify recipe blocks", pytrace=False)
    if language == "sh":
        launcher = ['"/absolute/path/to/reviewed-venv/bin/python"']
        continuation = "\\\n"
    else:
        launcher = ["&", r"'C:\Aegis Review\reviewed-venv\Scripts\python.exe'"]
        continuation = "`\n"
    prefix = [*launcher, "-I", "-m", "aegis_cli.manager_adjudication"]
    config = ["--config", _recipe_variable("MANAGER_CONFIG", language),
              "--config-digest", _recipe_variable("MANAGER_CONFIG_SHA256", language)]
    expected = [
        ("prepare-help", ["prepare", "--help"]),
        ("verify-help", ["verify", "--help"]),
        ("prepare", ["prepare", *config, "--manifest", _recipe_variable("REVIEWED_MANIFEST_COMMIT", language)]),
        ("verify", ["verify", *config, "--anchor", _recipe_variable("ACCEPTED_ADJUDICATION_COMMIT", language)]),
    ]
    lines = [block.replace(continuation, "").splitlines() for block in blocks]
    if [len(block) for block in lines] != [2, 1, 1]:
        pytest.fail(f"{language} adjudication recipe has an unexpected command count", pytrace=False)
    recipes = {}
    for line, (name, operands) in zip([line for block in lines for line in block], expected):
        # Keep the shell quoting and require separators even after quoted operands.
        tokens = r"[ \t]+".join(f"({re.escape(token)})" for token in prefix + operands)
        matched = re.fullmatch(rf"[ \t]*{tokens}[ \t]*", line)
        if matched is None:
            pytest.fail(f"{language} adjudication {name} recipe has unexpected argv", pytrace=False)
        recipes[name] = matched
    return recipes, spans, len(launcher)


def _parse_adjudication_recipes(guide, language):
    recipes, _, launcher_size = _match_adjudication_recipes(guide, language)
    return {name: matched.groups()[launcher_size:] for name, matched in recipes.items()}


def _change_adjudication_operand(guide, language, verb, token, replacement, *, separator=False):
    recipes, spans, _ = _match_adjudication_recipes(guide, language)
    matched = recipes[verb]
    group = matched.groups().index(token) + 1
    start, end = matched.span(group)
    if separator:
        start, end = end, matched.start(group + 1)
    body_start, body_end = spans[("prepare", "verify").index(verb) + 1]
    changed = matched.string[:start] + replacement + matched.string[end:]
    return guide[:body_start] + changed + guide[body_end:]


def _recipe_argv(args, language, values):
    variables = {_recipe_variable(name, language): value for name, value in values.items()}
    return [variables.get(token, token) for token in args]


@pytest.fixture(scope="session")
def adjudication_guide():
    return (Path(REPO_ROOT) / "docs" / "manager-adjudication.md").read_text(encoding="utf-8")


@pytest.fixture(scope="session")
def adjudication_recipes(adjudication_guide):
    return {language: _parse_adjudication_recipes(adjudication_guide, language) for language in ("sh", "powershell")}


@pytest.mark.parametrize("language", ["sh", "powershell"])
def test_documented_adjudication_rejects_fence_suffix(adjudication_guide, language):
    _, end = _adjudication_recipe_spans(adjudication_guide, language)[-1]
    closer_end = end + len("\n```")
    changed = adjudication_guide[:closer_end] + "trailing text" + adjudication_guide[closer_end:]
    with pytest.raises(pytest.fail.Exception, match=f"^{language} adjudication recipe has an invalid fence$"):
        _parse_adjudication_recipes(changed, language)


@pytest.mark.parametrize("language", ["sh", "powershell"])
@pytest.mark.parametrize("variation", ["quoted-prose", "wide-separator"])
def test_documented_adjudication_mutations_target_prepare_block(adjudication_guide, language, variation):
    config = _recipe_variable("MANAGER_CONFIG", language)
    if variation == "quoted-prose":
        guide = f"The prepare command uses {config}.\n\n" + adjudication_guide
    else:
        guide = _change_adjudication_operand(adjudication_guide, language, "prepare", config, "  ", separator=True)
        assert guide != adjudication_guide
    _parse_adjudication_recipes(guide, language)
    _check_adjudication_operand_mutations(guide, language)


def _check_adjudication_operand_mutations(adjudication_guide, language):
    for verb, name in (("prepare", "MANAGER_CONFIG"), ("prepare", "MANAGER_CONFIG_SHA256"),
                       ("prepare", "REVIEWED_MANIFEST_COMMIT"), ("verify", "ACCEPTED_ADJUDICATION_COMMIT")):
        old = _recipe_variable(name, language)
        changed = _change_adjudication_operand(adjudication_guide, language, verb, old,
                                              _recipe_variable("CHANGED_OPERAND", language))
        assert changed != adjudication_guide
        with pytest.raises(pytest.fail.Exception, match=f"{language} adjudication {verb} recipe has unexpected argv"):
            _parse_adjudication_recipes(changed, language)

    config = _recipe_variable("MANAGER_CONFIG", language)
    joined = _change_adjudication_operand(adjudication_guide, language, "prepare", config, "", separator=True)
    assert joined != adjudication_guide
    with pytest.raises(pytest.fail.Exception, match=f"{language} adjudication prepare recipe has unexpected argv"):
        _parse_adjudication_recipes(joined, language)
    _parse_adjudication_recipes(adjudication_guide, language)


@pytest.mark.parametrize("language", ["sh", "powershell"])
def test_documented_adjudication_rejects_changed_operands(adjudication_guide, language):
    _check_adjudication_operand_mutations(adjudication_guide, language)


@pytest.mark.parametrize("language", ["sh", "powershell"])
def test_documented_adjudication_recipes_preserve_shell_argv(
    adjudication_recipes, adjudication_guide, language, tmp_path,
):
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

    # This venv records shell argv for comparison with the parsed recipes.
    venv = tmp_path / "reviewed  venv"
    scratch = tmp_path / "shell-env"
    scratch.mkdir()
    child_env = _adjudication_child_env(scratch)
    created = _run_adjudication_child([sys.executable, "-I", "-B", "-m", "venv", "--without-pip", str(venv)],
                                      cwd=tmp_path, env=child_env, timeout=60)
    _require_success(created, "Recipe probe venv creation")
    python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    queried = _run_adjudication_child(
        [str(python), "-I", "-B", "-c", 'import json, sysconfig; print(json.dumps(sysconfig.get_path("purelib")))'],
        cwd=tmp_path, env=child_env, timeout=30,
    )
    _require_success(queried, "Recipe probe package directory")
    if len(queried.stdout) > 4096:
        pytest.fail("Recipe probe returned oversized metadata", pytrace=False)
    try:
        path = json.loads(queried.stdout)
    except json.JSONDecodeError:
        pytest.fail("Recipe probe returned malformed metadata", pytrace=False)
    if type(path) is not str or not Path(path).is_absolute():
        pytest.fail("Recipe probe returned an invalid package directory", pytrace=False)
    purelib = Path(path)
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
    commands = (("prepare-help", "verify-help"), ("prepare",), ("verify",))
    blocks = _adjudication_recipe_blocks(adjudication_guide, language)
    for index, (recipe, names) in enumerate(zip(blocks, commands)):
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
        result = _run_adjudication_child(argv, cwd=tmp_path, env={**child_env, **env}, timeout=30)
        _require_success(result, f"Documented {language} recipe {index + 1}")
        assert result.stderr == ""
        assert [json.loads(line) for line in result.stdout.splitlines()] == [
            [str(python), 1, _recipe_argv(adjudication_recipes[language][name], language, env)[3:]] for name in names
        ]


def test_documented_adjudication_help_uses_installed_wheel(
    adjudication_recipes, reviewed_adjudication_python, tmp_path,
):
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

    for language, argv in adjudication_recipes.items():
        for verb, option, meaning in (
            ("prepare", "--manifest", "Full ID of the control commit containing the reviewed adjudication manifest."),
            ("verify", "--anchor", "Full commit ID of the accepted signed adjudication."),
        ):
            helped = _run_adjudication(reviewed_adjudication_python, argv[f"{verb}-help"],
                                       cwd=caller, env=env, timeout=30)
            _require_success(helped, f"Documented {language} {verb} help")
            assert helped.returncode == 0 and helped.stderr == ""
            help_text = " ".join(helped.stdout.split())
            assert f"aegis_cli.manager_adjudication {verb}" in help_text
            assert option in help_text and meaning in help_text
            assert "Path to the registered manager config." in help_text
            assert "Owner-pinned SHA-256 digest of the exact config bytes." in help_text
    assert not marker.exists()


def sign(env, owner_home, trailer):
    if type(trailer) is not str or not trailer or not trailer.isprintable():
        pytest.fail("Owner signing requires a single-line trailer", pytrace=False)
    signed = run(["git", "-c", "user.name=Owner", "-c", "user.email=owner@example.invalid",
                  "-c", "gpg.format=ssh", "-c", "user.signingkey=" + str(env["key"]),
                  "commit", "--allow-empty", "--no-verify", "-S", "-qm", "Owner review\n\n" + trailer],
                 cwd=env["control"], env=owner_home, timeout=10)
    _require_success(signed, "Owner signing")
    return git(env["control"], "rev-parse", "HEAD")


def test_owner_prepares_and_verifies_through_module_command(adjudication_recipes, manager_root, request):
    if not signing_ok():
        pytest.skip("needs Git SSH commit signing")
    owner_home = Home(manager_root / "owner-home").env
    python = request.getfixturevalue("reviewed_adjudication_python")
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

    def owner_recipe(language, verb, commit):
        values = {"MANAGER_CONFIG": str(env["config"]), "MANAGER_CONFIG_SHA256": pin,
                  "REVIEWED_MANIFEST_COMMIT": commit, "ACCEPTED_ADJUDICATION_COMMIT": commit}
        argv = _recipe_argv(adjudication_recipes[language][verb], language, values)
        return _run_adjudication(python, argv, cwd=manager_root, env=owner_home, timeout=25)

    missing_anchor = "f" * len(env["revision"])
    path.write_text(json.dumps({**label, "previous_anchor": missing_anchor}), encoding="utf-8")
    git(env["control"], "add", "adjudication/label.json")
    git(env["control"], "commit", "-qm", "Label with unavailable predecessor")
    incomplete = git(env["control"], "rev-parse", "HEAD")
    refused = owner_recipe("sh", "prepare", incomplete)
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
    prepared = owner_recipe("sh", "prepare", revision)
    _require_success(prepared, "Documented POSIX prepare")
    assert prepared.stderr == ""
    prepared_ps = owner_recipe("powershell", "prepare", revision)
    _require_success(prepared_ps, "Documented PowerShell prepare")
    assert prepared_ps.stderr == "" and prepared_ps.stdout == prepared.stdout
    payload = json.loads(prepared.stdout)
    assert payload["statement"]["audit_head"] == signed_head
    assert payload["statement"]["schema"] == "aegis.manager-adjudication/v2"
    trailer = payload["required_trailer"]
    anchor = sign(env, owner_home, trailer)
    refused = owner_recipe("sh", "verify", missing_anchor)
    assert refused.returncode == 1 and refused.stdout == ""
    assert json.loads(refused.stderr) == {
        "status": "refused", "reason": "missing_anchor",
        "next_action": "Pass the full commit ID of the accepted signed adjudication to --anchor "
                       "and make its chain available in the control repository.",
    }
    verified = owner_recipe("sh", "verify", anchor)
    _require_success(verified, "Documented POSIX verify")
    assert verified.stderr == ""
    verified_ps = owner_recipe("powershell", "verify", anchor)
    _require_success(verified_ps, "Documented PowerShell verify")
    assert verified_ps.stderr == "" and verified_ps.stdout == verified.stdout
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
    assert owner_recipe("sh", "verify", anchor).stdout == verified.stdout

    audit = env["store"] / "audit.jsonl"
    intact = audit.read_bytes()
    audit.write_bytes(b"".join(intact.splitlines(keepends=True)[:2]))
    try:
        refused = owner_recipe("sh", "verify", anchor)
        assert refused.returncode == 1 and refused.stdout == ""
        assert json.loads(refused.stderr) == {"status": "refused", "reason": "audit_checkpoint_unavailable"}
    finally:
        audit.write_bytes(intact)
    assert owner_recipe("sh", "verify", anchor).stdout == verified.stdout

    with ThreadPoolExecutor(max_workers=2) as executor:
        preparing = executor.submit(owner_recipe, "sh", "prepare", revision)
        verifying = executor.submit(owner_recipe, "powershell", "verify", anchor)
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
