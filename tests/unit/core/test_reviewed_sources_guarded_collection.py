"""Exercise reviewed-source collection in a fresh interpreter with the patch guard."""

import pytest

from tests.helpers_reviewed_sources import git_environment, run_isolated_test


def test_redaction_collects_with_the_patch_guard(tmp_path):
    env = git_environment()
    env.pop("PYTEST_ADDOPTS", None)
    env.pop("PYTEST_PLUGINS", None)
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["AEGIS_PATCH_GUARD"] = "on"
    result = run_isolated_test(
        "import pytest\n"
        "raise SystemExit(pytest.main(['--collect-only', '-q', '-p', 'no:cacheprovider',\n"
        "    '--basetemp', sys.argv[2], 'tests/unit/core/test_redaction.py']))\n",
        tmp_path / "child",
        env=env,
    )
    stdout = result.stdout.decode(errors="replace")
    stderr = result.stderr.decode(errors="replace")
    assert result.returncode == 0, stdout + stderr
    assert "tests/unit/core/test_redaction.py::test_no_module_imports_a_private_name_of_redaction" in stdout
    assert "runtime patch guard metrics:" in stdout


@pytest.mark.parametrize("order", ["import-first", "alternate-first"])
@pytest.mark.parametrize("form", [
    "reload", "evict", "run-module", "run-module-alter-sys", "run-path", "run-path-canonical",
    "spec", "concurrent-spec",
])
def test_reviewed_census_uses_one_audit_owner(tmp_path, form, order):
    program = """
from concurrent.futures import ThreadPoolExecutor
from importlib import import_module, reload
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import runpy
from threading import Barrier

import pytest

repo = Path.cwd()
helper_path = repo / 'tests' / 'helpers_reviewed_sources.py'
name = 'tests.helpers_reviewed_sources'
fixture, form, order = Path(sys.argv[2]), sys.argv[3], sys.argv[4]
refusal = '^live-tree census enumeration is forbidden:'
sys_names = set(vars(sys))
installations = []

def observe(event, args):
    if event == 'sys.addaudithook':
        installations.append(event)

def ordinary_import():
    return vars(import_module(name))

def load_spec(alias):
    spec = spec_from_file_location(alias, helper_path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return vars(module)

def alternate_load():
    if form == 'reload':
        return vars(reload(import_module(name)))
    if form == 'evict':
        # This interpreter is isolated and owns the imported test helper.
        import_module(name)
        sys.modules.pop(name)
        return ordinary_import()
    if form in ('run-module', 'run-module-alter-sys'):
        return runpy.run_module(name, alter_sys=form == 'run-module-alter-sys')
    if form in ('run-path', 'run-path-canonical'):
        run_name = name if form == 'run-path-canonical' else '<probe>'
        return runpy.run_path(str(helper_path), run_name=run_name)
    if form == 'spec':
        return load_spec('reviewed_sources_probe')
    assert form == 'concurrent-spec'
    barrier = Barrier(2, timeout=10)

    def overlapping_load(alias):
        barrier.wait()
        return load_spec(alias)

    with ThreadPoolExecutor(max_workers=2) as executor:
        left, right = executor.map(overlapping_load, ('reviewed_left', 'reviewed_right'))
    check_active_guard(left)
    return right

def check_active_guard(scope):
    source = repo / 'tests' / 'unit' / 'core' / 'test_redaction.py'
    enumeration = compile('os.listdir(root)', str(source), 'exec')
    with pytest.raises(AssertionError, match=refusal):
        with scope['census_guard'](repo):
            with pytest.raises(AssertionError, match=refusal):
                exec(enumeration, {'os': os, 'root': repo})
    assert 'tests' in os.listdir(repo)

sys.addaudithook(observe)
loaders = (ordinary_import, alternate_load)
if order == 'alternate-first':
    loaders = loaders[::-1]
first = loaders[0]()
check_active_guard(first)
frozen = first['freeze_fixture_sources'](fixture, [('tests/first.py', '# first\\n')])
(fixture / 'tests' / 'second.py').write_text('# second\\n', encoding='utf-8')
first['git'](fixture, 'add', 'tests/second.py')

# Record a violation attributed to the fixture's census module before the next load.
module_file = fixture / 'tests' / 'unit' / 'core' / 'test_redaction.py'
enumeration = compile('os.listdir(root)', str(module_file), 'exec')
with pytest.raises(AssertionError, match=refusal):
    exec(enumeration, {'os': os, 'root': fixture})

second = loaders[1]()
check_active_guard(second)
assert second['reviewed_python_paths'](fixture) == frozen == ('tests/first.py',)
with pytest.raises(AssertionError, match=refusal):
    with second['census_guard'](fixture, module_file=module_file):
        pytest.fail('the saved violation must refuse entry')
assert len(installations) == 1, installations
assert set(vars(sys)) == sys_names
"""
    result = run_isolated_test(program, tmp_path, form, order)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
