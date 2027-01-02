"""Run Linux command-boundary refusal tests under sealed logging hosts."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from importlib.machinery import PathFinder
from importlib.util import find_spec
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace
import warnings

import pytest

from aegis_core.diagnostic_messages import receipt_value
from aegis_core.team_host_registry import TEAM_HOSTS
from tests.integration import hierarchy_fake_claude as fake_claude
from tests.integration import test_team_conformance as conformance
from tests.integration.hierarchy_fake_wrapper import python_argv
from tests.integration.test_team_conformance import FakeHosts, write_shell_free_fake


ROOT = Path(__file__).resolve().parents[2]
GATE = Path(__file__).resolve()
PHASES = ("setup", "call", "teardown")
# Both Python 3.9 and 3.12 collected 8,419 contract nodes at ca8b7172d.
MAX_NODES = 16_384
MAX_NODE_CHARS = 32767
MAX_REASON_INPUT = 8192
MAX_IMPORT_ROOTS = 128
MAX_IMPORT_PATH_CHARS = 4096
MAX_IMPORT_ARG_BYTES = 32768

# Public host-plan, native-host and wake binding refusals. A function selector
# enrolls all its parameters and the test's own successful retries.
ENFORCEMENT = {
    "test_hierarchy_add_role_host_plan.py": tuple(
        f"test_planned_add_role_refuses_unassigned_host[{role}-{host}-{request_kind}]"
        for role in ("front-door", "orchestrator", "root", "router", "decider", "implementer", "integrator", "reviewer")
        for host in TEAM_HOSTS
        for request_kind in ("unassigned", "native")
    ),
    "test_hierarchy_host_plan.py": (
        "test_a_host_the_plan_does_not_assign_is_refused_and_binds_nothing",
        "test_a_native_thread_is_refused_in_a_team_run",
        "test_a_claude_team_role_takes_no_background_assistants_or_extra_folders",
        "test_root_is_checked_against_the_plans_root_host",
        "test_add_role_through_a_copied_base_answers_to_the_mailboxs_own_plan",
        "test_differing_plans_in_the_request_base_and_the_mailboxs_base_are_refused",
        "test_a_handoff_to_a_host_the_plan_does_not_assign_is_refused_per_entry_and_binds_nothing",
        "test_a_handoff_of_the_front_door_stand_in_is_checked_against_its_listed_host",
        "test_a_handoff_of_root_is_checked_against_the_plans_root_host",
        "test_a_handoff_refuses_a_successor_record_for_another_session_or_host",
    ),
    "test_hierarchy_provision.py": (
        "test_a_native_thread_needs_its_actual_session",
        "test_mr1_r9_start_host_matches_the_governing_plan",
        "test_mr1_r9_copied_base_launcher_refuses_before_executing_a_host",
        "test_mr1_r10_standin_start_refuses_before_argv",
        "test_mr1_r10_copied_standin_launcher_never_executes",
        "test_mr4_2h_planned_registered_hosts_refuse_every_public_path",
    ),
    "test_hierarchy_handoff_completeness.py": ("test_planned_handoff_wrong_host_refuses_then_retries",),
    "test_hierarchy_launcher_hosts.py": (
        "test_a_native_host_is_refused_at_start",
        "test_a_stand_in_is_refused_at_start",
        "test_a_codex_team_refuses_its_stand_in_at_start",
    ),
    "test_hierarchy_launcher.py": ("test_resume_refuses_a_native_thread",),
    "test_hierarchy_delivery.py": (
        "test_invalid_profiles_launch_nothing_and_record_nothing",
        "test_a_binding_replaced_after_the_first_check_stops_the_launch",
    ),
    "test_hierarchy_background.py": (
        "test_invalid_background_profiles_launch_nothing",
        "test_background_mode_is_for_claude_only",
        "test_background_is_refused_where_it_cannot_apply",
    ),
}

# These cases already use Landlock with their own per-item logging fakes.
SELF_SEALED = {
    "test_team_conformance.py": (
        "test_unqualified_root_is_refused_at_run_init",
        "test_resume_refuses_mismatched_host_profile",
        "test_kernel_exec_requires_active_domain",
    ),
}

def contract_nodes(module, function, labels=()):
    base = f"tests/contract/test_{module}.py::{function}"
    return {f"{base}[{label}]" for label in labels} if labels else {base}


def version_exceptions():
    process = "process_ratchets"
    refusal = "refusal_inventory_analyzer"
    codec = "tools_private_codec_reach"
    codec_inventory = "test_r11_untaken_bindings_enter_static_inventory_and_refuse_reach"
    codec_runtime = "test_r9_runtime_bindings_enter_inventory_and_refuse_reach"
    protocol_names = ("_make", "_asdict", "_replace", "_fields", "_field_defaults")
    scopes = tuple(f"{scope}-{module}" for scope in ("module", "class", "global_function")
                   for module in ("message_codec", "message_codec_store"))
    type_syntax = (
        contract_nodes(refusal, "test_round5h_unlisted_binding_nodes_default_to_unknown", (
            "adapter-store_field", "adapter-name_field", "codec-store_field", "codec-name_field",
        ))
        | contract_nodes(codec, codec_runtime, (
            r"if False:\n    type _Hidden = int\n-_Hidden-minimum6",
            r"class Public:\n    if False:\n        type _Hidden = int\n-_Hidden-minimum7",
        ))
        | contract_nodes(codec, codec_inventory, (f"type _Hidden = int-_Hidden-minimum3-{scope}" for scope in scopes))
        | contract_nodes(codec, "test_r11_argon_untaken_protocol_spellings_stay_private", (
            rf"if False:\n    type NAME = int\n-minimum2-{name}" for name in protocol_names
        ))
        | contract_nodes(codec, "test_r12_any_depth_binding_forms_are_inventoried_and_refused", (
            r"def public[_hidden](): pass\n-minimum13",
            r"def public[*_hidden](): pass\n-minimum14",
            r"def public[**_hidden](): pass\n-minimum15",
            r"class Public[_hidden]: pass\n-minimum16",
            r"type Public[_hidden] = tuple[_hidden]\n-minimum17",
        ))
    )
    match_syntax = (
        contract_nodes(process, "test_implicit_binding_writes_refuse", (
            r"match value:\n    case CODE:\n        pass",
            r"match value:\n    case [*CODE]:\n        pass",
            r"match value:\n    case {**CODE}:\n        pass",
        ))
        | contract_nodes(process, "test_positional_sources_and_untraced_values_fail_closed", (
            f"{entry}-{case}" for entry in ("selector", "refusal", "inventory")
            for case in ("match_as", "match_star", "match_mapping")
        ))
        | contract_nodes(refusal, "test_round5h_match_capture_is_unknown", ("adapter", "codec"))
        | contract_nodes(refusal, "test_unmodeled_statement_cannot_capture_a_refusing_callable", ("adapter", "codec"))
        | contract_nodes(refusal, "test_round5m_pattern_owner_never_falls_through_to_outer_class", (
            f"{deletion}-{pattern}-adapter" for deletion in ("del", "delattr")
            for pattern in ("capture", "class_pattern")
        ))
        | contract_nodes(refusal, "test_round5n_nonlocal_stops_at_nearest_binding_scope", (
            f"{position}-{store}-{pattern}-adapter" for position in ("binding_first", "nested_first")
            for store in ("outer_store", "no_outer_store")
            for pattern in ("match_capture", "match_star", "mapping_rest")
        ))
        | contract_nodes(codec, codec_runtime, (
            r"if False:\n    match 1:\n        case _hidden: pass\n-_hidden-minimum2",
            r"if False:\n    match [1]:\n        case [*_hidden]: pass\n-_hidden-minimum3",
            r"if False:\n    match {}:\n        case {**_hidden}: pass\n-_hidden-minimum4",
            r"class Public:\n    if False:\n        match 1:\n            case _hidden: pass\n-_hidden-minimum5",
        ))
        | contract_nodes(codec, codec_inventory, (
            f"{statement}-_hidden-minimum{index}-{scope}"
            for index, statement in enumerate((
                r"match 1:\n    case _hidden: pass",
                r"match [1]:\n    case [*_hidden]: pass",
                r"match {}:\n    case {**_hidden}: pass",
            )) for scope in scopes
        ))
        | contract_nodes(codec, "test_r11_argon_exact_source_bindings_are_inventoried_and_refused", (
            r"match 0:\n    case 1 as _hidden: pass\n-_hidden-minimum0",
        ))
        | contract_nodes(codec, "test_r11_argon_untaken_protocol_spellings_stay_private", (
            rf"match 0:\n    case 1 as NAME: pass\n-minimum1-{name}" for name in protocol_names
        ))
        | contract_nodes("confined_parent_fd", "test_private_descriptor_uses_flags_disallowed_forms", (
            "match-guard-and-body",
        ))
    )
    return {(3, 9): match_syntax | type_syntax, (3, 10): type_syntax, (3, 11): type_syntax}


ENVIRONMENT_EXCEPTIONS = {
    "tests/contract/test_version.py::test_the_build_takes_its_version_from_the_module":
        "setuptools.config.pyprojecttoml",
    "tests/contract/test_private_state_exclusions.py::test_manifest_character_ranges_leave_private_files_in_the_source_list":
        "setuptools.command.egg_info",
    "tests/contract/test_private_state_exclusions.py::test_private_state_stays_out_of_sdist":
        "setuptools.command.egg_info",
}


class GateRefusal(Exception):
    """Diagnostic for an incomplete or unqualified gate run."""


def bounded_receipt_field(value, limit):
    rendered = receipt_value(value, limit)
    return rendered if len(rendered) <= limit else "[diagnostic omitted]"


def report_reason(report):
    detail = report.longrepr
    if hasattr(report, "wasxfail"):
        reason = report.wasxfail
    elif isinstance(detail, tuple) and len(detail) == 3:
        # Pytest's skip report carries a path, a line number and the reason.
        reason = detail[2]
    else:
        reason = getattr(getattr(detail, "reprcrash", None), "message", detail)
    if not isinstance(reason, str) or not reason:
        return "reason unavailable"
    for index, char in enumerate(reason):
        if char in "\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029":
            reason = reason[:index]
            break
        if index == MAX_REASON_INPUT:
            return "[reason omitted: first line too long]"
    return bounded_receipt_field(reason, 120)


class Collection:
    def __init__(self, node_limit=MAX_NODES):
        self.node_limit = node_limit
        self.nodes = ()
        self.collection_failed = False
        self.limit_error = None

    def pytest_collectreport(self, report):
        self.collection_failed |= not report.passed

    def pytest_collection_finish(self, session):
        count = len(session.items)
        if count > self.node_limit:
            self.limit_error = f"collection node cap exceeded ({count} collected, cap {self.node_limit})"
        elif any(len(item.nodeid) > MAX_NODE_CHARS for item in session.items):
            self.limit_error = f"node ID length cap exceeded (cap {MAX_NODE_CHARS})"
        else:
            self.nodes = tuple(item.nodeid for item in session.items)

    def checked_nodes(self, status, *, collect_only=False):
        if self.limit_error is not None:
            raise GateRefusal(self.limit_error)
        if self.collection_failed or (collect_only and status != pytest.ExitCode.OK):
            raise GateRefusal(f"pytest collection error (exit {int(status)})")
        collected = set(self.nodes)
        if len(collected) != len(self.nodes):
            raise GateRefusal("repeated collected node ID")
        return collected


class FinalOutcomes(Collection):
    def __init__(self, environment_exceptions):
        super().__init__()
        self.reports = {}
        self.repeated = False
        self.import_skip_reasons = {
            node: f"Skipped: could not import {module!r}: No module named {module.split('.')[0]!r}"
            for node, module in environment_exceptions.items()
        }
        self.import_skips = set()

    def pytest_runtest_logreport(self, report):
        if self.limit_error is not None:
            return
        if len(report.nodeid) > MAX_NODE_CHARS:
            self.limit_error = f"node ID length cap exceeded (cap {MAX_NODE_CHARS})"
            return
        if len(self.reports) >= self.node_limit and report.nodeid not in self.reports:
            count = len(self.reports) + 1
            self.limit_error = f"run report node cap exceeded ({count} observed, cap {self.node_limit})"
            return
        phases = self.reports.setdefault(report.nodeid, {})
        self.repeated |= report.when in phases
        outcome = "xfail" if hasattr(report, "wasxfail") else report.outcome
        phases[report.when] = (outcome, "" if outcome == "passed" else report_reason(report))
        reason = self.import_skip_reasons.get(report.nodeid)
        if reason is not None and outcome == "skipped" and report.when in ("setup", "call"):
            detail = report.longrepr
            if isinstance(detail, tuple) and len(detail) == 3 and detail[2] == reason:
                self.import_skips.add(report.nodeid)

    def describe_incomplete(self, node):
        reports = self.reports.get(node, {})
        observed = [(phase, *reports.get(phase, ("unobserved", ""))) for phase in PHASES]
        fields = [f"{phase}={bounded_receipt_field(outcome, 16)}" for phase, outcome, _reason in observed]
        fields.extend(f"{phase} reason={reason}" for phase, _outcome, reason in observed if reason)
        return f"{bounded_receipt_field(node, 200)} [{', '.join(fields)}]"

    def problems(self, collected, expected, exceptions):
        if self.repeated:
            raise GateRefusal("repeated pytest phase report")
        passed = set()
        skipped = set()
        for node, phases in self.reports.items():
            states = tuple(phases.get(phase, (None, ""))[0] for phase in PHASES)
            if states == ("passed", "passed", "passed"):
                passed.add(node)
            if states in (("skipped", None, "passed"), ("passed", "skipped", "passed")):
                skipped.add(node)
        if not exceptions <= expected:
            raise GateRefusal("version exception absent from the independent inventory")
        environment_nodes = self.import_skip_reasons.keys()
        if not environment_nodes <= expected or environment_nodes & exceptions:
            raise GateRefusal("invalid environment exception inventory")
        required = expected - exceptions - environment_nodes
        missing = (expected - collected) | (required - passed) | (exceptions - skipped)
        missing |= environment_nodes - (skipped & self.import_skips)
        extra = (collected | set(self.reports)) - expected
        return missing, extra


def run_pytest(root, selectors, audit, *options, plugins=()):
    args = ["--rootdir", str(root), "--import-mode=importlib", "-p", "no:cacheprovider",
            "-o", "addopts=", "-o", "faulthandler_timeout=0", "-qq", *options]
    args.extend(str(root / selector) for selector in selectors)
    with open(os.devnull, "w", encoding="utf-8") as quiet, redirect_stdout(quiet), redirect_stderr(quiet):
        return pytest.main(args, plugins=[audit, *plugins])


def collect_inventory(root, selectors, *, node_limit=MAX_NODES):
    audit = Collection(node_limit)
    status = run_pytest(root, selectors, audit, "--noconftest", "--collect-only")
    collected = audit.checked_nodes(status, collect_only=True)
    # Explicit paths and disabled conftests make the inventory independent of
    # the execution run's collection hooks. Every source selector must exist,
    # including its full parameter ID when specified.
    keys = collected | {node.split("[", 1)[0] for node in collected}
    keys.update(node.split("::", 1)[0] for node in collected)
    if set(selectors) - keys:
        raise GateRefusal("source inventory omitted a module or function")
    return collected


def verify_run(root, selectors, expected, exceptions=(), *, environment_exceptions=None, plugins=(), scratch=None):
    audit = FinalOutcomes(environment_exceptions or {})
    options = ("--basetemp", str(scratch)) if scratch is not None else ()
    status = run_pytest(root, selectors, audit, *options, plugins=plugins)
    missing, extra = audit.problems(audit.checked_nodes(status), expected, set(exceptions))
    if status != pytest.ExitCode.OK or missing or extra:
        incomplete = []
        remaining = 700
        for node in sorted(missing)[:4]:
            sample = audit.describe_incomplete(node)
            if len(sample) > remaining:
                break
            incomplete.append(sample)
            remaining -= len(sample) + 2
        unexpected = [receipt_value(node, 200) for node in sorted(extra)[:4]]
        raise GateRefusal(
            f"pytest exit {int(status)}, incomplete nodes {len(missing)} ({', '.join(incomplete)}), "
            f"unexpected nodes {len(extra)} ({', '.join(unexpected)})"
        )


def boundary_selectors(inventory):
    return tuple(f"tests/integration/{module}::{name}" for module, names in inventory.items() for name in names)


def contract_modules(root):
    # These are repository-owned source paths. The inventory also works in
    # history-less snapshots.
    return tuple(sorted(path.relative_to(root).as_posix()
                        for path in (root / "tests/contract").rglob("test_*.py")))


def use_fixture_interpreter(monkeypatch, link):
    monkeypatch.setattr(conformance, "_whitespace_free_launcher", lambda executable: str(link))


class LauncherFakes:
    """Point the legacy launcher fixture at already admitted executable files."""

    def __init__(self, path, interpreter, install_legacy):
        self.path = path
        self.interpreter = interpreter
        self.install_legacy = install_legacy

    @pytest.fixture(autouse=True)
    def gate_launcher_fakes(self, monkeypatch):
        use_fixture_interpreter(monkeypatch, self.interpreter)
        if not self.install_legacy:
            return

        def install(folder):
            target = Path(folder) / "claude"
            target.symlink_to(self.path / "claude")
            # Launch creates its Codex wrapper before Hosts installs Claude.
            codex = Path(folder) / "codex"
            codex.unlink()
            codex.symlink_to(self.path / "codex")
            return target

        monkeypatch.setattr(fake_claude, "install", install)


def environment_exception_package(entries):
    packages = {module.split(".", 1)[0] for module in entries.values()}
    if len(packages) != 1 or "" in packages:
        raise GateRefusal("contract environment exceptions must share one top-level package")
    return next(iter(packages))


def package_missing(entries, find_package=find_spec):
    package = environment_exception_package(entries)
    try:
        return find_package(package) is None
    except (ImportError, ValueError):
        raise GateRefusal(f"contract environment exception package probe failed for {package}") from None


def active_environment_exceptions(entries, inventory, parent_missing, child_missing):
    if not entries.keys() <= inventory:
        raise GateRefusal("environment exception absent from the independent inventory")
    package = environment_exception_package(entries)
    if parent_missing != child_missing:
        raise GateRefusal(f"contract environment exception package availability disagrees for {package}")
    return entries if parent_missing else {}


def show_environment_exceptions(entries):
    for node, module in entries.items():
        warnings.warn(f"Contract environment exception: {node} skipped because {module} is unavailable",
                      stacklevel=2)


def child_mode(mode, scratch, parent_missing=None):
    if mode == "controls":
        scratch.mkdir()
        completion_controls(scratch)
        return
    if mode == "contracts":
        child_missing = package_missing(ENVIRONMENT_EXCEPTIONS)
        modules = contract_modules(ROOT)
        inventory = collect_inventory(ROOT, modules)
        exceptions = version_exceptions()
        if not set.union(*exceptions.values()) <= inventory:
            raise GateRefusal("a reviewed version exception has no collected node")
        active = active_environment_exceptions(
            ENVIRONMENT_EXCEPTIONS, inventory, parent_missing, child_missing,
        )
        verify_run(ROOT, ("tests/contract",), inventory, exceptions.get(sys.version_info[:2], ()),
                   environment_exceptions=active, scratch=scratch)
        return
    if mode not in ("enforcement", "self-sealed"):
        raise GateRefusal("unknown gate mode")
    selectors = boundary_selectors(ENFORCEMENT if mode == "enforcement" else SELF_SEALED)
    plugins = (LauncherFakes(Path(os.environ["PATH"]), scratch.parent / "python", mode == "enforcement"),)
    verify_run(ROOT, selectors, collect_inventory(ROOT, selectors), plugins=plugins, scratch=scratch)


def parent_contract_import_roots():
    # Transfer the effective parent search roots as data. The child still
    # starts isolated, so it does not process ambient Python startup settings.
    excluded = {str(ROOT), str(ROOT / "tests"), str(Path.cwd())}
    roots = {}
    remaining = MAX_IMPORT_ARG_BYTES
    for entry in sys.path:
        if not isinstance(entry, str):
            continue
        if len(entry) > MAX_IMPORT_PATH_CHARS or "\0" in entry:
            raise GateRefusal("invalid contract import root")
        if not os.path.isabs(entry):
            continue
        try:
            resolved = str(Path(entry).resolve(strict=True))
            if resolved in excluded or resolved in roots:
                continue
            if len(roots) >= MAX_IMPORT_ROOTS:
                raise GateRefusal("contract import root count exceeds limit")
            size = len(os.fsencode(resolved)) + 1
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, RuntimeError, ValueError):
            raise GateRefusal("contract import root unavailable") from None
        if size > remaining or size > MAX_IMPORT_PATH_CHARS + 1:
            raise GateRefusal("contract import arguments exceed limit")
        roots[resolved] = None
        remaining -= size
    return tuple(roots)


def run_child(mode, scratch, environment, hosts=None):
    bootstrap = (
        "import runpy, sys\n"
        "root, script, mode, scratch, *imports = sys.argv[1:]\n"
        "observation = []\n"
        "if mode == 'contracts':\n"
        "    observation, imports = imports[:1], imports[1:]\n"
        "sys.path[:0] = [root, root + '/tests']\n"
        "if imports:\n"
        "    sys.path[:] = list(dict.fromkeys([*sys.path[:2], *imports, *sys.path[2:]]))\n"
        "sys.argv = [script, mode, scratch, *observation]\n"
        "runpy.run_path(script, run_name='__main__')\n"
    )
    argv = [sys.executable, "-I", "-B", "-c", bootstrap, str(ROOT), str(GATE), mode, str(scratch)]
    timeout = {"contracts": 1500, "controls": 45}.get(mode, 420)
    parent_missing = False
    try:
        if hosts is None:
            if mode == "contracts":
                parent_missing = package_missing(ENVIRONMENT_EXCEPTIONS)
                argv.append("absent" if parent_missing else "present")
                argv.extend(parent_contract_import_roots())
            result = subprocess.run(argv, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=timeout)
        else:
            result = hosts.run_landlocked(argv, environment, timeout)
    except GateRefusal as refusal:
        pytest.fail(str(refusal), pytrace=False)
    except (OSError, subprocess.TimeoutExpired):
        pytest.fail(f"{mode} subprocess unavailable", pytrace=False)
    if result.returncode or result.stdout or result.stderr:
        message = receipt_value(result.stderr, 1000)
        pytest.fail(f"{mode} subprocess exit {result.returncode}. {message}", pytrace=False)
    if parent_missing:
        show_environment_exceptions(ENVIRONMENT_EXCEPTIONS)


def install_host_gate(root):
    hosts = FakeHosts(root)
    for tool in ("git", "ps"):
        found = shutil.which(tool, path=os.defpath)
        if found is None:
            pytest.fail(f"required fixture program unavailable: {tool}", pytrace=False)
        hosts.support[tool] = Path(found).resolve(strict=True)
    git_core = Path("/usr/lib/git-core/git")
    if git_core.is_file():
        # Git repack can launch its own binary through the compiled exec-path.
        hosts.support["git exec-path binary"] = git_core.resolve(strict=True)
    (hosts.path / "git").symlink_to(hosts.support["git"])
    write_shell_free_fake(
        hosts.path / "ps",
        "import json, subprocess\n"
        "request = os.environ.get('FAKE_PS_ARGV')\n"
        "if request is None:\n"
        f"    os.execv({str(hosts.support['ps'])!r}, sys.argv)\n"
        "if len(request) > 16384:\n"
        "    raise SystemExit(96)\n"
        "try:\n"
        "    words = json.loads(request)\n"
        "except (ValueError, RecursionError):\n"
        "    raise SystemExit(96) from None\n"
        f"prefix = [sys.executable, '-I', {str(ROOT / 'tools/hierarchy_mailbox.py')!r}, '--root']\n"
        "if (not isinstance(words, list) or len(words) != 8 or words[:4] != prefix\n"
        "        or words[5:7] != ['bind', '--request']\n"
        "        or not all(isinstance(word, str) and os.path.isabs(word) for word in (words[4], words[7]))):\n"
        "    raise SystemExit(96)\n"
        "try:\n"
        "    code = subprocess.run(words, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15).returncode\n"
        "except (OSError, ValueError, subprocess.TimeoutExpired):\n"
        "    raise SystemExit(96) from None\n"
        "raise SystemExit(code)\n",
    )
    hosts.programs.add("ps")
    write_shell_free_fake(hosts.executable("bwrap"), "raise SystemExit(1)\n")
    return hosts


def require_kernel_controls(hosts, root, environment):
    outside = write_shell_free_fake(root / "unlisted", "raise SystemExit(0)\n")
    executables = [hosts.executable(name) for name in sorted(hosts.programs - {"ps"})]
    grandchild = (
        "import errno, subprocess, sys\n"
        "try:\n"
        "    subprocess.run([sys.argv[1]], timeout=5, check=True)\n"
        "except OSError as refusal:\n"
        "    assert refusal.errno == errno.EACCES\n"
        "else:\n"
        "    raise SystemExit(1)\n"
    )
    child = (
        "import subprocess, sys\n"
        "for executable in sys.argv[1:-1]:\n"
        "    assert subprocess.run([executable], timeout=5).returncode == 97\n"
        f"subprocess.run([sys.executable, '-I', '-c', {grandchild!r}, sys.argv[-1]], timeout=10, check=True)\n"
    )
    argv = [sys.executable, "-I", "-c", child, *map(str, executables), str(outside)]
    result = hosts.run_landlocked(argv, environment, timeout=30)
    assert (result.returncode, not result.stdout, not result.stderr) == (0, True, True)
    verify_fake_log(hosts.log, b"".join(os.fsencode(executable) + b"\n" for executable in executables))


def verify_fake_log(path, expected):
    # The log belongs to the fixture. Refuse extra data without allocating or
    # printing it, even when a command unexpectedly reached a registered fake.
    try:
        with path.open("rb") as stream:
            matches = stream.read(len(expected) + 1) == expected
    except OSError:
        pytest.fail("registered fake execution log unavailable", pytrace=False)
    if not matches:
        pytest.fail("unexpected registered fake execution", pytrace=False)


def write_control(path, source):
    path.write_text(source, encoding="utf-8")
    return path.name


def completion_controls(tmp_path):
    # Directory collection exercises collect_ignore. The inventory explicitly
    # identifies both modules, so disappearing a module cannot turn it green.
    root = tmp_path / "cases"
    root.mkdir()
    good = write_control(root / "test_good.py", "def test_good():\n    pass\n")
    lost = write_control(root / "test_lost.py", "def test_lost():\n    pass\n")
    write_control(root / "conftest.py", "collect_ignore = ['test_lost.py']\n")
    expected = collect_inventory(root, (good, lost))
    with pytest.raises(GateRefusal, match="incomplete nodes 1"):
        verify_run(root, (str(root),), expected)

    invalid = write_control(root / "test_invalid.py", "def test_invalid(:\n")
    with pytest.raises(GateRefusal, match=r"^collection node cap exceeded \(2 collected, cap 1\)$"):
        collect_inventory(root, (good, lost), node_limit=1)
    with pytest.raises(GateRefusal, match=r"^pytest collection error \(exit 2\)$"):
        collect_inventory(root, (invalid,))
    with pytest.raises(GateRefusal, match="^repeated collected node ID$"):
        collect_inventory(root, (good, good))
    assert collect_inventory(root, (good, lost)) == expected

    dropped = root / "dropped"
    dropped.mkdir()
    name = write_control(dropped / "test_parameter.py",
                         "import pytest\n@pytest.mark.parametrize('n', [0, 1])\ndef test_case(n):\n    pass\n")
    write_control(
        dropped / "conftest.py",
        "def pytest_collection_modifyitems(items):\n"
        "    items[:] = [item for item in items if item.name != 'test_case[1]']\n",
    )
    with pytest.raises(GateRefusal, match="incomplete nodes 1"):
        verify_run(dropped, (name,), collect_inventory(dropped, (name,)))

    for index, (body, teardown) in enumerate((
        ("pytest.fail('control')", "pass"),
        ("pass", "pytest.fail('control')"),
        ("pass", "pytest.skip('control')"),
        ("pass", "pytest.xfail('control')"),
    )):
        name = write_control(
            root / f"test_fault_{index}.py",
            "import pytest\n@pytest.fixture\ndef resource():\n    yield\n"
            f"    {teardown}\ndef test_fault(resource):\n    {body}\n",
        )
        with pytest.raises(GateRefusal, match="incomplete nodes 1"):
            verify_run(root, (name,), collect_inventory(root, (name,)))

    name = write_control(
        root / "test_version.py",
        "import pytest\n@pytest.mark.parametrize('label', ['match_as', 'match_as_extra'])\n"
        "def test_version(label):\n    pytest.skip('control')\n",
    )
    expected = collect_inventory(root, (name,))
    one = {"test_version.py::test_version[match_as]"}
    with pytest.raises(GateRefusal, match="incomplete nodes 1"):
        verify_run(root, (name,), expected, one)
    verify_run(root, (good, name), collect_inventory(root, (good, name)), expected)

    name = write_control(
        root / "test_required_skip.py",
        "import pytest\ndef test_required():\n    pytest.skip('required fixture reason\\nsecond line')\n",
    )
    expected = collect_inventory(root, (name,))
    with pytest.raises(GateRefusal, match="incomplete nodes 1") as failure:
        verify_run(root, (name,), expected)
    receipt = str(failure.value)
    assert "test_required_skip.py::test_required" in receipt
    assert "setup=passed, call=skipped, teardown=passed" in receipt
    assert "required fixture reason" in receipt
    assert "second line" not in receipt
    environment_exception_controls(tmp_path)
    grouped_environment_exception_controls(tmp_path)


def environment_exception_controls(tmp_path):
    root = tmp_path / "environment-exception"
    root.mkdir()
    package = "_team_conformance_gate_missing_package_control"
    module = f"{package}.config"
    accepted = write_control(root / "test_import_skip.py", "import pytest\n"
                             f"def test_environment():\n    pytest.importorskip({module!r})\n")
    node = f"{accepted}::test_environment"
    entries = {node: module}
    missing = package_missing(entries)
    assert missing
    active = active_environment_exceptions(entries, {node}, missing, missing)

    def run(name, exceptions):
        verify_run(root, (name,), collect_inventory(root, (name,)), environment_exceptions=exceptions)

    run(accepted, active)
    with pytest.warns(UserWarning) as observed:
        show_environment_exceptions(active)
    assert len(observed) == 1
    assert node in str(observed[0].message)
    assert module in str(observed[0].message)

    for label, body, state in (
        ("pass", "pass", "passed"),
        ("fail", "pytest.fail('control')", "failed"),
        ("skip", "pytest.skip('control')", "skipped"),
        ("wrong_import", f"pytest.skip(\"could not import {module!r}: different cause\")", "skipped"),
    ):
        name = write_control(root / f"test_{label}.py", f"import pytest\ndef test_environment():\n    {body}\n")
        entry = {f"{name}::test_environment": module}
        with pytest.raises(GateRefusal, match=f"incomplete nodes 1 .*{name}::test_environment.*call={state}"):
            run(name, entry)
    name = write_control(root / "test_setup_error.py", "import pytest\n@pytest.fixture\ndef sample():\n"
                         "    pytest.fail('setup control')\n\ndef test_environment(sample):\n    pass\n")
    with pytest.raises(GateRefusal, match="incomplete nodes 1 .*test_setup_error.py::test_environment.*setup=failed"):
        run(name, {f"{name}::test_environment": module})

    write_control(root / f"{package}.py", "")
    found = package_missing(entries, lambda name: PathFinder.find_spec(name, [str(root)]))
    assert not found
    inactive = active_environment_exceptions(entries, {node}, found, found)
    run("test_pass.py", inactive)
    with pytest.raises(GateRefusal, match=f"incomplete nodes 1 .*{node}.*call=skipped"):
        run(accepted, inactive)
    for observation in (missing, found):
        with pytest.raises(GateRefusal, match="environment exception absent from the independent inventory"):
            active_environment_exceptions(entries, set(), observation, observation)
        with pytest.raises(GateRefusal, match="contract environment exception package availability disagrees"):
            active_environment_exceptions(entries, {node}, observation, not observation)
    run(accepted, active)


def grouped_environment_exception_controls(tmp_path):
    root = tmp_path / "grouped-environment-exceptions"
    root.mkdir()
    package = "_team_conformance_gate_missing_group_control"
    first = f"{package}.config"
    second = f"{package}.backend"
    probes = []

    def find_package(name):
        probes.append(name)
        return PathFinder.find_spec(name, [str(root)])

    for label, body, state in (
        ("exact", f"pytest.importorskip({second!r})", None),
        ("pass", "pass", "passed"),
        ("wrong_skip", "pytest.skip('different cause')", "skipped"),
    ):
        name = write_control(root / f"test_grouped_{label}.py", "import pytest\n"
                             f"def test_first():\n    pytest.importorskip({first!r})\n"
                             f"def test_second():\n    {body}\n")
        node = f"{name}::test_second"
        entries = {f"{name}::test_first": first, node: second}
        inventory = collect_inventory(root, (name,))
        probes.clear()
        missing = package_missing(entries, find_package)
        assert missing and probes == [package]
        active = active_environment_exceptions(entries, inventory, missing, missing)
        if state is None:
            verify_run(root, (name,), inventory, environment_exceptions=active)
        else:
            with pytest.raises(GateRefusal, match=f"incomplete nodes 1 .*{node}.*call={state}"):
                verify_run(root, (name,), inventory, environment_exceptions=active)

    mixed = {**entries, node: "_other_package.backend"}
    with pytest.raises(GateRefusal, match="^contract environment exceptions must share one top-level package$"):
        package_missing(mixed, find_package)
    assert probes == [package]
    with pytest.raises(GateRefusal, match="^contract environment exceptions must share one top-level package$"):
        active_environment_exceptions(mixed, inventory, True, True)


def test_completion_controls(tmp_path, monkeypatch):
    environment = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")}
    # Separate interpreter sessions can run concurrently, and retries start
    # with a fresh collector, reporter and scratch directory.
    with ThreadPoolExecutor(max_workers=2) as workers:
        runs = [workers.submit(run_child, "controls", tmp_path / label, environment) for label in ("one", "two")]
        for run in runs:
            run.result(timeout=60)
    if sys.platform != "linux":
        pytest.skip("TEAM-CONFORMANCE-PLATFORM-BOUNDARY")

    from tests.conftest import symlink_or_skip

    interpreter = tmp_path / "python"
    if len(os.fsencode(interpreter)) > 240 or any(char in str(interpreter) for char in " \t\n"):
        pytest.fail("gate scratch needs a whitespace-free interpreter alias", pytrace=False)
    symlink_or_skip(sys.executable, interpreter)
    use_fixture_interpreter(monkeypatch, interpreter)
    hosts = install_host_gate(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    environment = {
        "PATH": str(hosts.path), "HOME": str(home), "USERPROFILE": str(home),
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
    }
    require_kernel_controls(hosts, tmp_path, environment)
    command = python_argv("claude", fake_claude.HERE, tmp_path)
    # Preserve fixture auth and separate its login from refusal command calls.
    login_log = tmp_path / "fixture-login.log"
    write_shell_free_fake(
        hosts.executable("claude"),
        f"# {fake_claude.HERE.name}\n"
        "if sys.argv[1:] == ['auth', 'login']:\n"
        f"    with open({str(login_log)!r}, 'a', encoding='utf-8') as stream:\n"
        "        stream.write('login\\n')\n"
        "else:\n"
        f"    with open({str(hosts.log)!r}, 'a', encoding='utf-8') as stream:\n"
        "        stream.write('claude\\n')\n"
        f"os.execv({command[0]!r}, {command!r} + sys.argv[1:])\n",
    )
    run_child("enforcement", tmp_path / "enforcement", environment, hosts)
    verify_fake_log(login_log, b"login\n" * 5)
    expected_calls = b"".join(os.fsencode(hosts.executable(name)) + b"\n"
                              for name in sorted(hosts.programs - {"ps"}))
    verify_fake_log(hosts.log, expected_calls)
    # The existing per-command boundary treats Git and ps as ELF support.
    # Its local tests do not need the wake race's census stand-in.
    support = tmp_path / "self-sealed-path"
    support.mkdir()
    for name in sorted(hosts.programs - {"ps"}):
        (support / name).symlink_to(hosts.executable(name))
    for name in ("git", "ps"):
        (support / name).symlink_to(hosts.support[name])
    run_child("self-sealed", tmp_path / "self-sealed", {**environment, "PATH": str(support)})
    verify_fake_log(hosts.log, expected_calls)


def worker_path_noise(tmp_path):
    missing = [str(tmp_path / f"missing-{index}") for index in range(MAX_IMPORT_ROOTS + 1)]
    return [str(ROOT), str(ROOT / "tests"), str(Path.cwd()), "", "relative", None, *missing]


def test_contract_import_roots_ignore_worker_path_noise(tmp_path, monkeypatch):
    first, second = tmp_path / "first", tmp_path / "second"
    for root in (first, second):
        root.mkdir()
        write_control(root / "_gate_import_order_fixture.py", f"ROOT = {str(root.resolve())!r}\n")
    first_root, second_root = str(first.resolve()), str(second.resolve())
    probe = tmp_path / "probe.py"
    write_control(
        probe,
        "from importlib.util import find_spec\n"
        "import sys\n"
        "from _gate_import_order_fixture import ROOT\n"
        "assert sys.flags.isolated\n"
        f"assert sys.path[2:4] == {[first_root, second_root]!r}\n"
        f"assert ROOT == {first_root!r}\n"
        "assert (find_spec('setuptools') is None) == (sys.argv[3] == 'absent')\n",
    )
    path = [first_root, second_root]
    monkeypatch.setattr("tests.integration.test_team_conformance_gate.GATE", probe)
    monkeypatch.setattr("tests.integration.test_team_conformance_gate.sys",
                        SimpleNamespace(path=path, executable=sys.executable))
    environment = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")}
    run_child("contracts", tmp_path / "clean", environment)
    alias = str(second / ".." / first.name)
    path[:1] = [*worker_path_noise(tmp_path), alias, *([first_root] * MAX_IMPORT_ROOTS)]
    with ThreadPoolExecutor(max_workers=2) as workers:
        runs = [workers.submit(run_child, "contracts", tmp_path / label, environment)
                for label in ("shared", "retry")]
        for run in runs:
            run.result(timeout=30)


def test_contract_import_root_limits_refuse_before_launch_and_retry(tmp_path, monkeypatch):
    path = []
    for index in range(MAX_IMPORT_ROOTS + 1):
        root = tmp_path / str(index)
        root.mkdir()
        path.append(str(root.resolve()))
    launched = []
    completed_process = subprocess.CompletedProcess

    def launch(argv, **kwargs):
        launched.append(tuple(argv[10:]))
        return completed_process(argv, 0, "", "")

    monkeypatch.setattr("tests.integration.test_team_conformance_gate.sys",
                        SimpleNamespace(path=path, executable=sys.executable))
    monkeypatch.setattr("tests.integration.test_team_conformance_gate.subprocess",
                        SimpleNamespace(run=launch, TimeoutExpired=subprocess.TimeoutExpired))
    monkeypatch.setattr("tests.integration.test_team_conformance_gate.MAX_IMPORT_ARG_BYTES",
                        sum(len(os.fsencode(root)) + 1 for root in path))
    with pytest.raises(pytest.fail.Exception, match="^contract import root count exceeds limit$"):
        run_child("contracts", tmp_path / "count-refusal", {})
    assert launched == []
    path.pop()
    run_child("contracts", tmp_path / "count-retry", {})
    assert launched == [tuple(path)]

    first, second = path[:2]
    byte_limit = len(os.fsencode(first)) + 1
    monkeypatch.setattr("tests.integration.test_team_conformance_gate.MAX_IMPORT_ARG_BYTES", byte_limit)
    path[:] = [first, first, second]
    with pytest.raises(pytest.fail.Exception, match="^contract import arguments exceed limit$"):
        run_child("contracts", tmp_path / "byte-refusal", {})
    path[:] = [first, first, "bad\0path"]
    with pytest.raises(pytest.fail.Exception, match="^invalid contract import root$"):
        run_child("contracts", tmp_path / "malformed-refusal", {})
    assert len(launched) == 1
    path.pop()
    run_child("contracts", tmp_path / "byte-retry", {})
    assert launched[-1] == (first,)


@pytest.mark.skipif(sys.platform != "linux", reason="TEAM-CONFORMANCE-PLATFORM-BOUNDARY")
def test_contract_inventory_completion(tmp_path, monkeypatch):
    environment = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")}
    # The mailbox rollout tests insert this directory during execution.
    repeated = [str(ROOT / "tests" / "contract")] * MAX_IMPORT_ROOTS
    path = [*repeated, *sys.path, *worker_path_noise(tmp_path)]
    monkeypatch.setattr("tests.integration.test_team_conformance_gate.sys",
                        SimpleNamespace(path=path, executable=sys.executable))
    run_child("contracts", tmp_path / "contracts", environment)


def main():
    try:
        if len(sys.argv) not in (3, 4):
            raise GateRefusal("invalid gate invocation")
        mode, scratch, *observation = sys.argv[1:]
        if mode == "contracts":
            if observation not in (["absent"], ["present"]):
                raise GateRefusal("invalid contract environment observation")
            child_mode(mode, Path(scratch), observation == ["absent"])
        elif observation:
            raise GateRefusal("invalid gate invocation")
        else:
            child_mode(mode, Path(scratch))
    except GateRefusal as refusal:
        raise SystemExit(str(refusal)) from None


if __name__ == "__main__":
    main()
