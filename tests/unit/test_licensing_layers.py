"""Validate the licence files in a checkout or a source snapshot."""

from datetime import datetime
from email.parser import BytesParser
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
from zipfile import ZipFile

import pytest
from packaging.version import InvalidVersion, Version

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.9 and 3.10 use pytest's TOML dependency.
    import tomli as tomllib


ROOT = Path(__file__).resolve().parents[2]
ASAL_ID = "LicenseRef-Aegis-Source-Available-1.0"
ASAL = f"LICENSES/{ASAL_ID}.txt"
APACHE_COPY = "LICENSES/Apache-2.0.txt"
FAQ = "docs/licensing.md"
CONTRIBUTOR_TERMS = "docs/CONTRIBUTOR-TERMS.md"
LICENCE_FILES = ("LICENSE", "NOTICE", APACHE_COPY, ASAL, FAQ, CONTRIBUTOR_TERMS)
REGISTERS = {
    "docs/contributor-acceptances.tsv": (
        "account", "pull_request", "link", "acceptance_text_location", "accepted_at_utc",
        "version", "terms_sha256",
    ),
    "docs/reclassification-register.tsv": (
        "path", "target_commit", "target_tree", "engineering_reason", "provenance_summary",
        "retained_material_statement", "reviewer", "licensor_approval_ref",
        "counsel_ref_or_not_required_reason", "decision_file",
    ),
}
APACHE_ID = "Apache-2.0"
TABLE = "REUSE.toml"
ACCEPTANCES, RECLASSIFIED = REGISTERS
CUT_OVER = "docs/cut-over-record.tsv"
REGISTERS[CUT_OVER] = ("item", "route", "commit", "published_at_utc", "note")
RECORD_FILES = (TABLE, *REGISTERS)
UNLISTED = {"LICENSE", APACHE_COPY, ASAL, TABLE}
APACHE_FOLDERS = ("rules/", "skills/", "aegis_core/team_templates/")
ANCHOR = "53bc2e11d11119e05b24cf8cf51162c5cd996b6a"
TABLE_PIN = (1459, "b6ceac8501c63dbe6d685a2c6fddba78437c0fb7695bb7912cbed3a6b5675c09")
COPYRIGHT = "2026 Nicholas Seney; other holders of particular files are named in NOTICE"
TABLE_HELP = "never add a path to REUSE.toml"
REVIEWED_OVERLAPS = {}
_ID = "SPDX-License-" + "Identifier: "
OID = re.compile(r"[0-9a-fA-F]{40}")
SPDX_LINE = re.compile(
    rb"^(?:\xef\xbb\xbf|\xff\xfe|\xfe\xff)?[ \t]*(?:#|//|<!--|--|\.\.|/\*|\*|;|\"\"\"|''')?"
    rb"[ \t]*SPDX-License-Identifier:(.*)$", re.IGNORECASE
)
CLOSER = re.compile(rb"""(?:-->|\*/|'''|\"\"\")$""")
EXPRESSION = f"Apache-2.0 AND {ASAL_ID}"
APPROVED = {
    ASAL: "da89e3a6d8636c5fa584547d4c12c8d1c4b6b06e34623b7ddf59d3a8b271b3cf",
    CONTRIBUTOR_TERMS: "1975da8c5023b38d64ef02bf5b76adfe19e6e68971488db08ac2c526aba362f6",
    FAQ: "98fa40613e107937028951daaf89a398801312a47e3a72be0a79b1b62b46c5e2",
}
SECTION_SHA256 = "f5a07bf045dc1f75cb412ff7735d25c80eafc1c2cae7dc12e6d88ed0ece09763"
SECTION = "## Licence and contributing"
TEMPLATE = ".github/PULL_REQUEST_TEMPLATE.md"
ACCEPTANCE = "I accept the Aegis Contributor Terms 1.0"
REVIEW_MARKS = ("DRAFT pending", "pending counsel review", "[Counsel", "[Gap", "[Owner option")
NOTICE_HEADING = "Third-Party-Held Content (Apache Layer, A.2)"
NOTICE_ANCHOR = "See the LICENSE file for the full license text.\n"
NOTICE_QUALIFIER = (
    "From the Cut-over, files in the Aegis Layer are licensed under the Aegis "
    f"Source-Available License 1.0 instead ({ASAL}). The Layer record states each file's layer "
    f"({FAQ}). This NOTICE gives attribution only and does not set or change any file's licence."
)
APACHE_SHA256 = "1f38b0b41b57fbfa15e98a2c5b8e58488a06885472bdbb4d2c62d37cbe9c5e3c"
NOTICE_SHA256 = "0b1f89621d385e43deb844359be6279bbd1b179e0eeffffaa4de3019e74c7229"
CONVERSION = re.compile(
    r"(?<!not )\bconvert(?:s|ed|ing)?\b|\bconversion\b|\bchange(?:\s+|-)(?:date|licen[cs]e)\b",
    re.IGNORECASE,
)
OPEN_SOURCE = re.compile(r"\bopen(?:\s+|-)source\b", re.IGNORECASE)
OPEN_SOURCE_CONTEXTS = {
    ASAL: (
        ("This is not the Elastic License 2.0, its authors have not endorsed it, and it is not an "
         "open source licence."),
        ("Voluntary donations to, or sponsorship of, a developer for open-source work do not by "
         "themselves make sharing or a project Commercial."),
        ("(1) its own source code is published under a licence approved by the Open Source "
         "Initiative, and anyone may obtain, use and modify it at no charge;"),
        ("(3) any Software it includes carries this licence and NOTICE, "
         "with modified files marked as modified, and it states that the included Software is "
         "licensed under ASAL-1.0 and is not open source;"),
        ("(f) use it to develop open-source software and publish that software under any licence;"),
        ("B.7 Limitations. You may not (a) remove or obscure licence, copyright or trademark "
         "notices; or (b) describe the Aegis Layer, or a combined work as a whole that contains "
         "Aegis Layer material, as open source. Apache Layer material may be described as licensed "
         "under Apache-2.0, and a Free Community Integration's own code may be described under its "
         "own open-source licence."),
    ),
    FAQ: (
        ("writing genuinely free open-source integrations;"),
        ("Run Aegis in CI on an open-source project you maintain or contribute to, on any CI "
         "provider"),
        ("Publish a free open-source GitHub Action that installs Aegis from the official release and "
         "runs it"),
        ("Standing permission SP-1 (section 10) covers it if it serves open-source projects, "
         "education or the host's own community and is not advertised as a product"),
        ("A free open-source integration published by a company that sells a paid product"),
        ("Free if it is not Commercial, is not distributed in the course of a business, and does not "
         "promote a paid offering; it must carry the licence and NOTICE and must not be called open "
         "source."),
        ("3. if it includes any Aegis code, rules or data, it carries the licence and NOTICE, marks "
         "modified files, and says that part is under ASAL-1.0 and is not open source;"),
        ("2. it serves open-source projects, education, or the host's own community (for example a "
         "university's students and staff, or the members of a consortium that runs it);"),
    ),
}
SPDX_HEADER = re.compile(
    rb"SPDX-License-Identifier:[^\r\n]*" + re.escape(ASAL_ID.encode("ascii")), re.IGNORECASE
)
SOURCE_ROOTS = (
    ".aegis/rules", ".github", "aegis_cli", "aegis_core", "aegis_mcp", "aegis_sdk",
    "LICENSES", "docs", "rules", "skills", "tests", "tools",
)
ROOT_FILES = (
    ".aegis/.gitignore", ".aegis/config.json", ".gitattributes", ".gitignore", "CHANGELOG.md",
    "CONTRIBUTING.md", "LICENSE", "MANIFEST.in", "Makefile", "NOTICE", "PRIVACY.md",
    "README.md", "SECURITY.md", "aegis", "allowed_signers", "governance/debrief_queue.jsonl",
    "pyproject.toml", "server.json", TABLE,
)
PRIVATE_OR_GENERATED = {
    "__pycache__", "adr", "archived", "build", "dist", "internal", "node_modules", "snapshots", "venv",
}
JOE = "Joe Seney"
ATTRIBUTED = {
    ".github/workflows/validate.yml": JOE,
    "CHANGELOG.md": JOE,
    "Makefile": JOE,
    "aegis_cli/cli.py": JOE,
    "aegis_core/ast/drivers/js/jsx.py": "KDF25",
    "aegis_core/ast/drivers/js/tokenizer.py": "KDF25",
    "aegis_core/ast/drivers/js/typescript.py": "KDF25",
    "aegis_core/ast/drivers/js/values.py": "KDF25",
    "aegis_core/ast/runner.py": JOE,
    "aegis_core/rule_inventory.py": JOE,
    "aegis_core/storage.py": JOE,
    "aegis_core/verification/mutation_tester.py": JOE,
    "pyproject.toml": JOE,
    "tests/conftest.py": JOE,
    "tests/unit/cli/test_cli.py": JOE,
    "tests/unit/cli/test_doctor.py": JOE,
    "tests/unit/cli/test_init.py": JOE,
    "tests/unit/cli/test_init_hooks.py": JOE,
    "tests/unit/core/test_ast_driver_runner.py": JOE,
    "tests/unit/core/test_evidence_integrity.py": JOE,
    "tests/unit/core/test_fcntl_optional.py": JOE,
    "tests/unit/core/test_js_ast_driver.py": "KDF25",
    "tests/unit/core/test_js_tokenizer.py": "KDF25",
    "tests/unit/core/test_ledger.py": JOE,
    "tests/unit/core/test_locking.py": JOE,
    "tests/unit/core/test_repo_slots_untrusted.py": JOE,
    "tests/unit/core/test_rule_inventory.py": JOE,
    "tests/unit/core/test_ruleyaml.py": JOE,
    "tests/unit/core/test_telemetry.py": JOE,
    "tests/unit/core/test_workspace_uninitialized.py": JOE,
    "tests/unit/verification/test_mutation_tester.py": JOE,
}


def _checkout_bytes(path):
    data = path.read_bytes()
    # Git for Windows can materialize the same repository text with CRLF.
    return data.replace(b"\r\n", b"\n") if os.name == "nt" else data


def _notice_attribution(notice):
    existing, heading, section = notice.partition(f"\n{NOTICE_HEADING}\n")
    assert heading, "NOTICE attribution section missing"
    before, qualifier, after = existing.partition(f"{NOTICE_ANCHOR}\n{NOTICE_QUALIFIER}\n")
    assert qualifier, "NOTICE qualifier missing or misplaced"
    original = (before + NOTICE_ANCHOR + after).encode("utf-8")
    assert hashlib.sha256(original).hexdigest() == NOTICE_SHA256, "Original NOTICE bytes changed"
    rows = [re.fullmatch(r"- `([A-Za-z0-9_./-]+)` — (.+)", line)
            for line in section.splitlines() if line]
    assert rows and all(rows), "NOTICE attribution row malformed"
    attribution = {row[1]: row[2] for row in rows}
    assert len(rows) == len(attribution), "NOTICE attribution path duplicated"
    assert attribution == ATTRIBUTED and list(attribution) == sorted(ATTRIBUTED), "NOTICE attribution changed"
    return attribution


def _check_layers(root):
    assert (root / ASAL).is_file(), "ASAL licence file missing"
    for name in ("LICENSE", APACHE_COPY):
        assert (root / name).is_file(), "Apache licence file missing"
        assert hashlib.sha256(_checkout_bytes(root / name)).hexdigest() == APACHE_SHA256, (
            "Apache licence bytes changed"
        )
    notice = _checkout_bytes(root / "NOTICE").decode("utf-8")
    clause_text = (root / ASAL).read_text(encoding="utf-8")
    assert CONVERSION.search(clause_text) is None, "ASAL contains conversion wording"

    faq = (root / FAQ).read_text(encoding="utf-8")
    terms = (root / CONTRIBUTOR_TERMS).read_text(encoding="utf-8")
    contributing = (root / "CONTRIBUTING.md").read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
    for text in (clause_text, notice, faq, terms, contributing):
        folded = text.casefold()
        assert not any(mark.casefold() in folded for mark in REVIEW_MARKS), "Review mark remains"

    for name in _notice_attribution(notice):
        path = root / name
        assert path.is_file(), "NOTICE attribution path missing"

    metadata = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    project = metadata["project"]
    assert project["license"] == EXPRESSION, "pyproject.toml: wrong licence expression"
    readme = _text(root / "README.md")
    assert ("Apache 2.0" in readme and "Aegis Source-Available License 1.0" in readme
            and re.search(r"\]\((?:[^)\s]+/)?docs/licensing\.md\)", readme)), "README.md: missing licence summary"
    assert project["license-files"] == list(LICENCE_FILES)
    assert "license-files" not in metadata["tool"]["setuptools"]
    assert not any(classifier.startswith("License :: OSI Approved") for classifier in project["classifiers"])
    manifest = (root / "MANIFEST.in").read_text(encoding="utf-8")
    includes = re.findall(r"^include +(.+)$", manifest, re.MULTILINE)
    assert sorted(includes) == sorted((*LICENCE_FILES, *RECORD_FILES, "README.md", "Makefile"))

    for name, text in ((ASAL, clause_text), ("NOTICE", notice), (FAQ, faq), (CONTRIBUTOR_TERMS, terms)):
        text = " ".join(text.split())
        for context in OPEN_SOURCE_CONTEXTS.get(name, ()):
            text = text.replace(context, "", 1)
        assert OPEN_SOURCE.search(text) is None, "ASAL described as open source"

    for name, digest in APPROVED.items():
        data = (root / name).read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(data).hexdigest() == digest, "Approved text changed"
    assert contributing.count(SECTION) == 1, "Licence section must occur once"
    section, end, _ = contributing[contributing.index(SECTION):].partition("\nData handling is described")
    assert end and hashlib.sha256(section.encode("utf-8")).hexdigest() == SECTION_SHA256, (
        "Contributor section changed"
    )
    template = (root / TEMPLATE).read_text(encoding="utf-8")
    assert template.count(ACCEPTANCE) == 1 and f"- [ ] {ACCEPTANCE}" in template.splitlines(), (
        "Contributor acceptance checkbox changed"
    )
    assert "https://github.com/nseney1/Aegis-Guardrails/blob/main/docs/CONTRIBUTOR-TERMS.md" in template

    for name in REGISTERS:
        list(_rows(root, name))


def minimum_setuptools(root=ROOT):
    error = "pyproject.toml: expected one setuptools>=VERSION build requirement"
    try:
        build = _package_config(root).get("build-system")
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise AssertionError(error) from None
    assert isinstance(build, dict), error
    requirements = build.get("requires")
    assert isinstance(requirements, list) and all(isinstance(req, str) for req in requirements), error
    entries = [req for req in requirements if re.match(r"\s*setuptools(?![\w.-])", req, re.I)]
    assert len(entries) == 1, error
    match = re.fullmatch(r"setuptools>=([0-9]+(?:\.[0-9]+)+)", entries[0])
    assert match, error
    return match[1]


def test_minimum_setuptools(tmp_path):
    assert minimum_setuptools() == "77.0.3"
    for data in (None, b"", b"[build-system]\n", b"[build-system]\nrequires = [", b"\xff"):
        if data is not None:
            _put(tmp_path, "pyproject.toml", data)
        with pytest.raises(AssertionError, match=r"pyproject\.toml"):
            minimum_setuptools(tmp_path)
    good = "setuptools>=77.0.3"
    for entries in ([], [good, good], [good, "Setuptools"], [good + ",<80"], [good + "rc1"],
                    ["setuptools==77.0.3"], ["setuptools>=77"], [1], good):
        _put(tmp_path, "pyproject.toml", f"[build-system]\nrequires = {json.dumps(entries)}\n".encode())
        with pytest.raises(AssertionError, match=r"pyproject\.toml"):
            minimum_setuptools(tmp_path)
    _put(tmp_path, "pyproject.toml", b'[build-system]\nrequires = ["setuptools-scm", "setuptools>=80.1"]\n')
    assert minimum_setuptools(tmp_path) == "80.1"


def probe_setuptools(runner, executable, imports, **options):
    # setuptools may make its vendored packaging available during import.
    script = (
        "try:\n"
        f"    import {imports}\n"
        "except ImportError:\n"
        "    print('unavailable')\n"
        "else:\n"
        "    print(setuptools.__version__)"
    )
    try:
        probe = runner([executable, "-I", "-B", "-c", script], timeout=30, **options)
    except subprocess.TimeoutExpired:
        pytest.fail("Offline wheel backend probe timed out", pytrace=False)
    except OSError:
        pytest.fail("Offline wheel backend probe failed to launch", pytrace=False)
    if probe.returncode:
        pytest.fail(f"Offline wheel backend probe exited {probe.returncode}", pytrace=False)
    if probe.stdout == "unavailable\n":
        return None
    if len(probe.stdout) > 257 or not probe.stdout.endswith("\n") or probe.stdout.count("\n") != 1:
        pytest.fail("Offline wheel backend probe returned malformed metadata", pytrace=False)
    try:
        return Version(probe.stdout[:-1])
    except InvalidVersion:
        pytest.fail("Offline wheel backend probe returned an invalid setuptools version", pytrace=False)


def test_failed_builder_protocol():
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("probe", 30)

    def failed(*args, **kwargs):
        return subprocess.CompletedProcess([], 1, "unavailable\n", "")

    for runner, reason in ((timeout, "timed out"), (failed, "exited 1")):
        with pytest.raises(pytest.fail.Exception, match=f"^Offline wheel backend probe {reason}$"):
            probe_setuptools(runner, "candidate", "setuptools")


def check_builder_selection(select, imports, reason, *, keyed=False):
    """Exercise each real selection loop at its process boundary."""
    unsuitable = ("absent", "68.1.2", "77.0.1", "no-licenses")
    seen = []

    def run(*args, **kwargs):
        if keyed:
            _, executable, isolated, flag, script, *names = args
            assert (isolated, flag) == ("-I", "-c") and tuple(names) == imports
            assert "for name in sys.argv[1:]" in script and "import_module(name)" in script
        else:
            executable, *flags, script = args[0]
            assert "-I" in flags and flags[-1] == "-c"
            assert "import " + ", ".join(imports) in script
            assert script.index("setuptools") < script.index("packaging.licenses")
            assert "print('unavailable')" in script and "print(setuptools.__version__)" in script
        assert kwargs["timeout"] == 30
        seen.append(executable)
        version = "77.0.3" if executable in ("vendored", "no-licenses") else executable
        if keyed:
            result = dict.fromkeys(names, "")
            result["setuptools"] = None if executable == "absent" else version
            if executable == "no-licenses":
                result["packaging.licenses"] = None
            output = json.dumps(result)
        else:
            output = "unavailable" if executable in ("absent", "no-licenses") else version
        return subprocess.CompletedProcess([], 0, output + "\n", "")

    for first in ("77.0.3", "84.2.1", "vendored"):
        seen.clear()
        assert select((*unsuitable, first, "unused"), run) == first
        assert seen == [*unsuitable, first]
    with pytest.raises(pytest.skip.Exception) as skipped:
        select(unsuitable, run)
    assert str(skipped.value) == reason
    for bad in ("invalid", "77.0.3\nextra", "1" * 4097):
        with pytest.raises(pytest.fail.Exception, match="probe"):
            select((bad, "77.0.3"), run)


def copy_licences(checkout, source):
    for name in (*LICENCE_FILES, *RECORD_FILES):
        (source / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(checkout / name, source / name)


def assert_wheel_licences(archive):
    metadata, = (name for name in archive.namelist() if name.endswith(".dist-info/METADATA"))
    prefix = metadata.rsplit("/", 1)[0] + "/"
    assert archive.getinfo(metadata).file_size <= 1 << 20
    headers = BytesParser().parsebytes(archive.read(metadata))
    assert headers.get_all("License-Expression") == [EXPRESSION], "wrong wheel licence expression"
    assert "License" not in headers, "unexpected legacy wheel licence"
    assert sorted(headers.get_all("License-File", [])) == sorted(LICENCE_FILES)
    for name in LICENCE_FILES:
        options = {prefix + "licenses/" + name, prefix + Path(name).name}
        member, = (item for item in archive.infolist() if item.filename in options)
        assert member.file_size == (ROOT / name).stat().st_size
        assert archive.read(member) == (ROOT / name).read_bytes()


def test_wheel_licence_expression():
    expression = f"License-Expression: {EXPRESSION}\n"
    legacy = f"License: {EXPRESSION}\n"
    prefix = "sample.dist-info/"
    for declaration in (legacy, legacy + expression, expression * 2, "License-Expression: MIT\n", expression):
        stream = BytesIO()
        with ZipFile(stream, "w") as archive:
            files = "".join(f"License-File: {name}\n" for name in LICENCE_FILES)
            archive.writestr(prefix + "METADATA", declaration + files)
            for name in LICENCE_FILES:
                archive.writestr(prefix + "licenses/" + name, (ROOT / name).read_bytes())
        with ZipFile(stream) as archive:
            if declaration == expression:
                assert_wheel_licences(archive)
            else:
                with pytest.raises(AssertionError, match="wheel licence"):
                    assert_wheel_licences(archive)


def test_verifier_metadata_pins():
    verifier = runpy.run_path(str(ROOT / ".github/scripts/verify_dist.py"))
    config = tomllib.loads((ROOT / "pyproject.toml").read_bytes().decode("utf-8"))
    project = config["project"]
    author, = project["authors"]
    dev = project["optional-dependencies"]["dev"]
    packages = sorted({p.partition(".")[0] for p in config["tool"]["setuptools"]["packages"]})
    expected = {
        "SUMMARY": "Summary: " + project["description"],
        "AUTHOR": "Author: " + author["name"],
        "KEYWORDS": "Keywords: " + ",".join(project["keywords"]),
        "REQUIRES_PYTHON": "Requires-Python: " + project["requires-python"],
        "PROJECT_URLS": tuple(f"Project-URL: {key}, {url}" for key, url in project["urls"].items()),
        "CLASSIFIERS": tuple("Classifier: " + value for value in project["classifiers"]),
        "DEV_REQUIREMENTS": tuple(dev),
        "OLD_REQUIREMENTS": tuple("Requires-Dist: " + req.replace(">=", " >=") + " ; extra == 'dev'"
                                  for req in sorted(dev)),
        "REQUIREMENTS": tuple(f'Requires-Dist: {req}; extra == "dev"' for req in dev),
        "ENTRY_POINTS": ("[console_scripts]\n" + "".join(
            f"{key} = {value}\n" for key, value in sorted(project["scripts"].items()))).encode(),
        "TOP_LEVEL": "".join(name + "\n" for name in packages).encode(),
    }
    assert len(packages) == 4
    for key, value in expected.items():
        assert verifier.get(key) == value, f"Update {key} in verify_dist.py to match pyproject.toml"


def test_verifier_licence_pins():
    verifier = runpy.run_path(str(ROOT / ".github/scripts/verify_dist.py"))
    assert verifier["LICENSE_FILES"] == LICENCE_FILES
    assert verifier["LICENSE_SHA256"] == {
        name: hashlib.sha256((ROOT / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        for name in LICENCE_FILES
    }
    assert verifier["LICENSE_SHA256"][ASAL] == APPROVED[ASAL]


def _source_files(root):
    paths = [root / name for name in ROOT_FILES]
    for source in SOURCE_ROOTS:
        for directory, dirs, files in os.walk(root / source):
            dirs[:] = [name for name in dirs if name not in PRIVATE_OR_GENERATED]
            paths.extend(Path(directory) / name for name in files if not name.startswith(".env")
                         and name not in {"coverage_baseline.txt", "postmortem-work-sessions.md"})
    return {path.relative_to(root).as_posix() for path in paths
            if not path.is_symlink() and path.is_file() and not path.name.endswith((".pyc", ".pyo"))}


def _text(path):
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def _git(root, *args, check=True):
    return subprocess.run(["git", *args], cwd=root, capture_output=True, timeout=60, check=check)


def _names(output):
    return set(output.decode("utf-8").split("\0")) - {""}


def _listed(root):
    paths = _source_files(root)
    if not (root / ".git").exists():
        return paths
    tracked = _names(_git(root, "ls-files", "-z").stdout)
    assert tracked and tracked <= paths, f"Tracked paths missing from known roots: {sorted(tracked - paths)}"
    return tracked


def _table(root, pins=TABLE_PIN):
    why = f"{TABLE}: malformed path table, {TABLE_HELP}"
    assert (root / TABLE).is_file(), f"{TABLE}: missing path table, {TABLE_HELP}"
    try:
        text = _text(root / TABLE)
        data = tomllib.loads(text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise AssertionError(why) from None
    assert text.startswith(f"# {_ID}{APACHE_ID}\nversion = 1\n"), why
    assert set(data) == {"version", "annotations"} and data["version"] == 1, why
    assert isinstance(data["annotations"], list) and len(data["annotations"]) == 1, why
    block = data["annotations"][0]
    assert isinstance(block, dict) and set(block) == {
        "path", "SPDX-FileCopyrightText", "SPDX-License-Identifier"}, why
    assert block["SPDX-FileCopyrightText"] == COPYRIGHT and block["SPDX-License-Identifier"] == APACHE_ID, why
    paths = block["path"]
    assert isinstance(paths, list) and all(isinstance(p, str) and p for p in paths), why
    assert paths == sorted(set(paths)) and not UNLISTED.intersection(paths), why
    assert [line.strip() for line in text.splitlines() if line.lstrip().startswith('"')] == [
        f'"{p}",' for p in paths], why
    assert all(not re.search(r"[*?\\\[\]\r\n]", p) and not Path(p).is_absolute()
               and ".." not in p.split("/") for p in paths), why
    digest = hashlib.sha256("".join(p + "\n" for p in paths).encode()).hexdigest()
    assert (len(paths), digest) == pins, f"{TABLE}: closed list changed, {TABLE_HELP}"
    return set(paths)


def _rows(root, name):
    fields = REGISTERS[name]
    assert (root / name).is_file(), f"{name}: missing register"
    try:
        header, *lines = _text(root / name).split("\n")
    except UnicodeDecodeError:
        raise AssertionError(f"{name}: expected UTF-8") from None
    assert tuple(header.split("\t")) == fields, f"{name}: header changed"
    assert lines and lines.pop() == "", f"{name}: missing final newline"
    for index, line in enumerate(lines, 2):
        values = line.split("\t")
        assert len(values) == len(fields) and all(v and v == v.strip() and "\r" not in v for v in values), (
            f"{name}:{index}: expected {len(fields)} filled fields")
        yield dict(zip(fields, values))


def _utc(value):
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def _cut_over(root):
    cut = None
    for row in _rows(root, CUT_OVER):
        assert row["route"] in ("R1", "R3") and OID.fullmatch(row["commit"]) and _utc(row["published_at_utc"]), (
            f"{CUT_OVER}: invalid route, commit or UTC time")
        if row["item"] == "cut-over":
            assert cut is None and row["route"] == "R1", f"{CUT_OVER}: expected one cut-over on route R1"
            cut = row["commit"]
    return cut


def _acceptances(root):
    terms = {("ACT-1.0", APPROVED[CONTRIBUTOR_TERMS])}
    for row in _rows(root, ACCEPTANCES):
        assert (row["version"], row["terms_sha256"]) in terms, f"{ACCEPTANCES}: unknown terms"
        assert _utc(row["accepted_at_utc"]), f"{ACCEPTANCES}: invalid UTC time"
        assert not any(re.search(r"\S@\S", field) for field in row.values()), f"{ACCEPTANCES}: email address"


def _decisions(root, files):
    decisions = {}
    for row in _rows(root, RECLASSIFIED):
        name, decision = row["path"], row["decision_file"]
        assert name in files and name not in UNLISTED and not name.endswith(".license"), (
            f"{RECLASSIFIED}: unknown source path")
        assert name not in decisions, f"{name}: two rows in {RECLASSIFIED}"
        assert OID.fullmatch(row["target_commit"]) and OID.fullmatch(row["target_tree"]), (
            f"{RECLASSIFIED}: invalid commit or tree")
        counsel = row["counsel_ref_or_not_required_reason"]
        if counsel.casefold().startswith("not required"):
            assert re.fullmatch(r"not required: \S.*", counsel), f"{RECLASSIFIED}: no counsel reason"
        assert decision.startswith("docs/") and decision in files, f"{name}: missing decision below docs/"
        lines = _text(root / decision).split("\n")
        if name in ATTRIBUTED:
            holder = re.escape(ATTRIBUTED[name])
            proof = re.compile(rf"Holder (?:agreement|content replaced): {holder}: \S.*")
            assert any(proof.fullmatch(line) for line in lines), f"{name}: no holder evidence in decision"
        returned = any(re.fullmatch(r"Returned to the Apache Layer: \S.*", line) for line in lines)
        decisions[name] = (row, returned)
    return decisions


def _complete_history(root, anchor):
    return ((root / ".git").exists()
            and _git(root, "rev-parse", "--is-shallow-repository").stdout.strip() == b"false"
            and _git(root, "cat-file", "-e", anchor + "^{commit}", check=False).returncode == 0)


def _history(root, cut, table, decisions):
    def require_commit(commit, name):
        assert _git(root, "cat-file", "-e", commit + "^{commit}", check=False).returncode == 0, (
            f"{name}: missing commit")

    def tree(commit, name):
        require_commit(commit, name)
        assert _git(root, "merge-base", "--is-ancestor", commit, "HEAD", check=False).returncode == 0, (
            f"{name}: commit is not an ancestor of HEAD")
        return _names(_git(root, "ls-tree", "-r", "--name-only", "-z", commit).stdout)

    if cut:
        assert tree(cut, CUT_OVER) - UNLISTED == table, f"{TABLE}: differs from Cut-over tree, {TABLE_HELP}"
    for row in _rows(root, CUT_OVER):
        if row["item"] != "cut-over":
            require_commit(row["commit"], CUT_OVER)
    for name, (row, _) in decisions.items():
        commit = row["target_commit"]
        assert name in tree(commit, name), f"{name}: absent from target commit"
        actual = _git(root, "rev-parse", commit + "^{tree}").stdout.decode("ascii").strip()
        assert actual == row["target_tree"].lower(), f"{name}: wrong tree in {RECLASSIFIED}"


def _check_offers(root, cut, candidates):
    log = _git(root, "log", "-i", "-M", "--format=", "--name-only", "-z",
               r"-G^[^A-Za-z]*SPDX-License-Identifier:[[:blank:]]*Apache-2\.0", cut + "..HEAD")
    offered = _names(log.stdout)
    for name in candidates:
        assert not {name, name + ".license"} & offered, f"{name}: earlier Apache offer needs a register row"


def _statements(data):
    """Keep the broad claim search independent of the line syntax."""
    data = data.replace(b"\0", b"")
    if b"spdx-license-identifier:" not in data.lower():
        return [], []
    lines, claims = [], []
    for index, raw in enumerate(re.split(rb"\r\n?|\n", data)):
        if SPDX_HEADER.search(raw):
            claims.append(index)
        match = SPDX_LINE.match(raw)
        if match:
            value = CLOSER.sub(b"", match[1].strip(b" \t")).strip(b" \t")
            lines.append((index, value.decode("utf-8", "replace")))
    return lines, claims


def _needs_neighbour(name, data):
    if name.endswith((".json", ".jsonl", ".tsv")) or name.startswith("tests/fixtures/") or b"\0" in data:
        return True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def _placement(name, data, index, help_text):
    if name.lower().endswith(".md"):
        raw = data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n").split("\n")
        text = raw[index].strip()
        nonblank = [i for i, line in enumerate(raw) if line.strip() and i != index]
        if nonblank and raw[nonblank[0]].strip() == "---":
            close = next((i for i in nonblank[1:] if raw[i].strip() == "---"), None)
            assert (close is not None and index > close and not any(line.strip() for line in raw[close+1:index])
                    and text.startswith("<!--") and text.endswith("-->")), (
                f"{name}: HTML comment must follow front matter. {help_text}")
            return
        assert text.startswith("<!--") and text.endswith("-->"), f"{name}: use an HTML comment. {help_text}"
    assert index < 5, f"{name}: place the line within the first five lines. {help_text}"


def _layer(root, name, files, table, decisions, cut):
    data = (root / name).read_bytes()
    registered = name in decisions
    active = registered and not decisions[name][1]
    required = name not in table or registered
    neighbour = name + ".license"
    side = _needs_neighbour(name, data)
    where = neighbour if side else name
    expected = ASAL_ID if active else APACHE_ID
    shipped = name not in table and name.startswith(APACHE_FOLDERS)
    choice = (APACHE_ID if shipped else expected if name in table or registered or not cut
              else f"{ASAL_ID} or {_ID}{APACHE_ID}")
    help_text = f"Use {_ID}{choice} in {where}. See 'New files' in CONTRIBUTING.md."
    lines, claims = _statements(data)
    if side:
        assert not lines and not claims, f"{name}: line inside a file needing a neighbour. {help_text}"
        if required:
            assert neighbour in files, f"{name}: missing neighbour. {help_text}"
            data = (root / neighbour).read_bytes()
            lines, claims = _statements(data)
    else:
        assert neighbour not in files, f"{name}: unexpected neighbour. {help_text}"
    if name in table and not active and not (side and registered):
        assert neighbour not in files, f"{name}: table file has no use for a neighbour. {help_text}"
        assert not claims and all(value == APACHE_ID for _, value in lines), (
            f"{name}: table file is Apache without an active register row. {help_text}")
        return APACHE_ID
    assert cut, f"{name}: file outside the closed list or reclassification before Cut-over. {TABLE_HELP}. {help_text}"
    assert len(lines) == 1, f"{name}: needs one SPDX line. {help_text}"
    index, value = lines[0]
    assert value in (APACHE_ID, ASAL_ID), f"{name}: unknown identifier. {help_text}"
    assert claims == ([index] if value == ASAL_ID else []), f"{name}: hidden Aegis claim. {help_text}"
    assert not shipped or value == APACHE_ID, f"{name}: a new file in this folder is {APACHE_ID}. {help_text}"
    assert not registered or value == expected, f"{name}: register and line disagree. {help_text}"
    _placement(where, data, index, help_text)
    return value


def _runs(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return
    if "\0" in text:
        return
    lines = [" ".join(line.split()) for line in text.splitlines() if line.strip()]
    for i in range(len(lines) - 11):
        yield tuple(lines[i:i + 12])


def _overlaps(root, candidates, apache, files, cut, reviewed):
    # Index only candidate runs. Walk each relevant Apache source once.
    wanted = {}
    for name in sorted(candidates):
        if reviewed.get(name, "").strip():
            continue
        suffix = Path(name).suffix
        for run in _runs((root / name).read_bytes()):
            wanted.setdefault(suffix, {})[run] = name
    if not wanted:
        return
    for old in sorted(apache):
        index = wanted.get(Path(old).suffix)
        if not index:
            continue
        if old in files:
            data = (root / old).read_bytes()
        elif cut:
            data = _git(root, "show", f"{cut}:{old}").stdout
        else:
            continue
        for run in _runs(data):
            assert run not in index, (
                f"{index[run]}: possible moved code from {old}. Review or use {_ID}{APACHE_ID}. "
                "See 'New files' in CONTRIBUTING.md.")


def _package_config(root):
    return tomllib.loads(_text(root / "pyproject.toml"))


def _check_expression(used, expression):
    for name, value in used.items():
        assert value in expression.split(" AND "), f"{name}: identifier outside the approved expression"


def check_licence_record(root, *, pins=TABLE_PIN, anchor=ANCHOR, reviewed=REVIEWED_OVERLAPS):
    table = _table(root, pins)
    cut = _cut_over(root)
    _acceptances(root)
    if not cut:
        for name in sorted(table):
            path = root / name
            assert path.is_file() and not path.is_symlink(), f"{name}: missing table file, {TABLE_HELP}"
    files = _listed(root)
    if not cut:
        # Includes the listed files awaiting the single Cut-over commit.
        files |= table
    decisions = _decisions(root, files)
    complete = _complete_history(root, anchor)
    if complete:
        _history(root, cut, table, decisions)

    layers = {}
    for name in sorted(files - UNLISTED):
        if name.endswith(".license"):
            owner = name[:-len(".license")]
            assert owner in files and owner not in UNLISTED and not owner.endswith(".license"), (
                f"{name}: orphan neighbour. See 'New files' in CONTRIBUTING.md.")
            continue
        layers[name] = _layer(root, name, files, table, decisions, cut)
    candidates = {name for name, value in layers.items() if name not in table and value == ASAL_ID}
    if candidates:
        unregistered = candidates - decisions.keys()
        if complete and cut and unregistered:
            _check_offers(root, cut, unregistered)
        later = {name for name, value in layers.items() if name not in table and value == APACHE_ID}
        _overlaps(root, candidates, table | later, files, cut if complete else None, reviewed)
    metadata = _package_config(root)
    config = metadata["tool"]["setuptools"]
    prefixes = tuple(config["package-dir"].get(p, p.replace(".", "/")) + "/" for p in config["packages"])
    _check_expression({n: v for n, v in layers.items() if n.startswith(prefixes)},
                      metadata["project"]["license"])
    return layers


def _shipped_lines(data):
    lines, claims = _statements(data)
    positions = {index for index, _ in lines} | set(claims)
    if not positions:
        return []
    return [(i, raw) for i, raw in enumerate(re.split(rb"\r\n?|\n", data)) if i in positions]


def check_package_licences(root, members, layers, expression=EXPRESSION):
    """Compare shipped source lines, including copies flattened by older setuptools."""
    directories = _package_config(root)["tool"]["setuptools"]["package-dir"]
    mapping = {key.replace(".", "/") + "/": value + "/" for key, value in directories.items()}
    legal = {suffix: name for name in LICENCE_FILES for suffix in (Path(name).name, "licenses/" + name)}
    used = {}
    for member, data in members.items():
        name = member
        parent, _, rest = member.partition("/")
        if parent.endswith(".dist-info"):
            if rest in ("METADATA", "WHEEL", "RECORD", "entry_points.txt", "top_level.txt"):
                continue
            name = legal.get(rest, member)
        elif member in ("PKG-INFO", "setup.cfg"):
            continue
        elif parent == "aegis_guardrails.egg-info" and rest in (
                "PKG-INFO", "SOURCES.txt", "dependency_links.txt", "entry_points.txt",
                "requires.txt", "top_level.txt"):
            continue
        else:
            for prefix, directory in mapping.items():
                if member.startswith(prefix):
                    name = directory + member[len(prefix):]
                    break
        owner = name[:-len(".license")] if name.endswith(".license") else name
        assert (owner in layers or name in UNLISTED) and (root / name).is_file(), f"{member}: no source file"
        assert _shipped_lines(data) == _shipped_lines((root / name).read_bytes()), f"{member}: differs from its source"
        used[member] = layers.get(owner, APACHE_ID)
    _check_expression(used, expression)
    return set(used.values())


def test_source_headers():
    check_licence_record(ROOT)


def _copy_layer_tree(tmp_path):
    paths = dict.fromkeys((*LICENCE_FILES, *REGISTERS, TEMPLATE, "CONTRIBUTING.md", "README.md", "MANIFEST.in", *ATTRIBUTED))
    for name in paths:
        destination = tmp_path / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, destination)


_HEADER = f"{_ID}{ASAL_ID}".encode("ascii")


@pytest.mark.parametrize("name", ["aegis_core/storage.py", "tests/unit/test_docs_links.py"],
                         ids=["attributed", "other"])
@pytest.mark.parametrize("payload", [
    b"\xef\xbb\xbf" + _HEADER, b"first\r# " + _HEADER, b"first\r\n# " + _HEADER,
    b"-- " + _HEADER, b".. " + _HEADER, b'"""' + _HEADER, _HEADER.lower(),
    _HEADER.decode("ascii").encode("utf-16"), b"x\n" * 4097 + b"# " + _HEADER,
    b"## " + _HEADER, b"REM " + _HEADER, b"%" + _HEADER, b"x = 1  # " + _HEADER,
], ids=["bom", "cr", "crlf", "dash", "dots", "quotes", "lower", "utf16", "late",
        "hashes", "rem", "percent", "code"])
def test_source_header_mutations(tmp_path, record, name, payload):
    _put(tmp_path, name, payload)
    assert SPDX_HEADER.search(payload.replace(b"\0", b""))
    reason = "inside a file" if b"\0" in payload else "table file is Apache"
    with pytest.raises(AssertionError, match=reason):
        check_licence_record(tmp_path, pins=record)
    _put(tmp_path, name, b"")
    assert check_licence_record(tmp_path, pins=record)[name] == APACHE_ID


@pytest.mark.parametrize("separator", [b"\r", b"\n", b"\r\n"], ids=["cr", "lf", "crlf"])
def test_hidden_header_stops_at_line_end(tmp_path, record, separator):
    name = "tests/.hidden/file.py"
    _put(tmp_path, name, b"# " + _HEADER)
    pins = _fixture_table(tmp_path, _source_files(tmp_path) - UNLISTED)
    assert _statements((tmp_path / name).read_bytes())[1] == [0]
    with pytest.raises(AssertionError, match="table file is Apache"):
        check_licence_record(tmp_path, pins=pins)
    split = _HEADER.replace(b": ", b":" + separator)
    _put(tmp_path, name, split)
    assert _statements(split) == ([(0, "")], [])
    with pytest.raises(AssertionError, match="table file is Apache"):
        check_licence_record(tmp_path, pins=pins)


def test_licensing_layers(tmp_path):
    _check_layers(ROOT)
    _copy_layer_tree(tmp_path)
    _check_layers(tmp_path)

    apache = (tmp_path / "LICENSE").read_bytes()
    attribution_path = next(iter(ATTRIBUTED))
    register_path = next(iter(REGISTERS))
    extra_column = (tmp_path / register_path).read_bytes().rstrip(b"\r\n") + b"\textra\n"
    terms = (tmp_path / CONTRIBUTOR_TERMS).read_bytes()
    clause = (tmp_path / ASAL).read_bytes()
    contributing = (tmp_path / "CONTRIBUTING.md").read_bytes()
    template = (tmp_path / TEMPLATE).read_bytes()
    for name, replacement, error in (
        (ASAL, clause.replace(b"Published Material stays", b"Published Material remains", 1),
         "Approved text changed"),
        (ASAL, b"Aegis Source-Available License 1.0\n", "Approved text changed"),
        (CONTRIBUTOR_TERMS, terms.splitlines()[0] + b"\n", "Approved text changed"),
        (FAQ, b"# Licensing\n", "Approved text changed"),
        ("CONTRIBUTING.md", contributing.replace(b"You can fork", b"You may fork", 1),
         "Contributor section changed"),
        ("CONTRIBUTING.md", contributing + SECTION.encode(), "Licence section must occur once"),
        ("NOTICE", (tmp_path / "NOTICE").read_bytes() + b"DRAFT pending\n", "Review mark remains"),
        (TEMPLATE, template.replace(b"I accept", b"I acknowledge"), "Contributor acceptance checkbox changed"),
        (TEMPLATE, template.replace(b"[ ]", b"[x]"), "Contributor acceptance checkbox changed"),
        (TEMPLATE, template + ACCEPTANCE.encode(), "Contributor acceptance checkbox changed"),
        (ASAL, None, "ASAL licence file missing"),
        (APACHE_COPY, None, "Apache licence file missing"),
        ("LICENSE", bytes([apache[0] ^ 1]) + apache[1:], "Apache licence bytes changed"),
        (ASAL, b"cHaNgE\nDaTe 2030-01-01", "ASAL contains conversion wording"),
        (attribution_path, None, "NOTICE attribution path missing"),
        (register_path, extra_column, f"{register_path}: header changed"),
        (CONTRIBUTOR_TERMS, terms + b"\nASAL is open source.\n", "ASAL described as open source"),
    ):
        path = tmp_path / name
        if replacement is None:
            path.unlink()
        else:
            path.write_bytes(replacement)
        with pytest.raises(AssertionError, match=rf"^{re.escape(error)}\b"):
            _check_layers(tmp_path)
        shutil.copyfile(ROOT / name, path)
        _check_layers(tmp_path)


# Small independent records use their own path pin and Git anchor.
OLD = "tests/unit/test_docs_links.py"
HELD = "aegis_core/storage.py"
NEW = "aegis_core/new.py"
RAW = "docs/data.json"
DECISION = "docs/reclassification/one.md"
WHEN = "2026-12-30T10:00:00Z"
AEGIS_LINE = f"# {_ID}{ASAL_ID}\n".encode()
APACHE_LINE = f"# {_ID}Apache-2.0\n".encode()
BODY = b"".join(f"value_{i} = {i}\n".encode() for i in range(24))


def _put(root, name, data):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _append(root, name, fields):
    with (root / name).open("ab") as stream:
        stream.write(("\t".join(fields) + "\n").encode())


def _date(root, commit="a" * 40, route="R1", time=WHEN):
    _append(root, CUT_OVER, ("cut-over", route, commit, time, "first publication"))


def _row(root, name, commit="b" * 40, tree="c" * 40, approval="DEC-1", reviewer="Reader",
         counsel="not required: own work", decision=DECISION):
    _append(root, RECLASSIFIED, (name, commit, tree, "rewrite", "own work", "nothing kept",
                                 reviewer, approval, counsel, decision))


def _fixture_table(root, names):
    paths = sorted(names)
    data = (f"# {_ID}Apache-2.0\nversion = 1\n\n[[annotations]]\npath = [\n"
            + "".join(f'    "{name}",\n' for name in paths)
            + ']\nSPDX-FileCopyrightText = "2026 Nicholas Seney; other holders of particular files '
              'are named in NOTICE"\nSPDX-License-Identifier = "Apache-2.0"\n')
    _put(root, TABLE, data.encode())
    return len(paths), hashlib.sha256(("\n".join(paths) + "\n").encode()).hexdigest()


@pytest.fixture
def record(tmp_path):
    for name, fields in REGISTERS.items():
        _put(tmp_path, name, ("\t".join(fields) + "\n").encode())
    for name, data in ((OLD, BODY), (HELD, b"original\n"), (RAW, b"{}"), (DECISION, b"Decision\n"),
                       ("pyproject.toml", (ROOT / "pyproject.toml").read_bytes())):
        _put(tmp_path, name, data)
    return _fixture_table(tmp_path, _source_files(tmp_path))


@pytest.mark.parametrize("kind", ["table", "new", "neighbour", "shipped"])
@pytest.mark.parametrize("stage", ["before", "after", "registered"])
@pytest.mark.parametrize("shape", ["none", "apache", "aegis", "unknown", "two", "late",
                                   "hashes", "rem", "percent", "code"])
def test_layer_shapes(tmp_path, record, kind, stage, shape):
    hidden = {"hashes": b"## ", "rem": b"REM ", "percent": b"% ", "code": b"x = 1  # "}
    data = {"none": b"x\n", "apache": APACHE_LINE, "aegis": AEGIS_LINE,
            "unknown": f"# {_ID}MIT\n".encode(), "two": APACHE_LINE + AEGIS_LINE,
            "late": b"\n" * 5 + AEGIS_LINE}.get(shape)
    if shape in hidden:
        data = APACHE_LINE + hidden[shape] + AEGIS_LINE[2:]
    if kind == "shipped":
        name, source = {"before": (OLD, b"x\n"), "after": (NEW, APACHE_LINE),
                        "registered": (NEW, AEGIS_LINE)}[stage]
        if stage != "before":
            _date(tmp_path)
        if stage == "registered":
            _row(tmp_path, name)
        _put(tmp_path, name, source)
        layers = check_licence_record(tmp_path, pins=record)
        if data == source:
            check_package_licences(tmp_path, {name: data}, layers)
        else:
            with pytest.raises(AssertionError, match="differs from"):
                check_package_licences(tmp_path, {name: data}, layers)
        return
    name = {"table": OLD, "new": NEW, "neighbour": "docs/new.json"}[kind]
    if stage != "before":
        _date(tmp_path)
    if stage == "registered":
        _row(tmp_path, name)
    if kind == "neighbour":
        _put(tmp_path, name, b"{}")
        _put(tmp_path, name + ".license", data)
    else:
        _put(tmp_path, name, data)

    if stage == "registered":
        valid = shape == "aegis"
    elif kind == "table":
        valid = shape in ("none", "apache")
    else:
        valid = stage == "after" and shape in ("apache", "aegis")
    if valid:
        check_licence_record(tmp_path, pins=record)
    else:
        with pytest.raises(AssertionError, match=re.escape(name)):
            check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("fault", ["added", "removed", "renamed", "first-line", "holder", "version", "second-block",
                                   "missing-table", "malformed",
                                   "duplicate", "unsorted", "pattern", "same-line", "missing-file"])
def test_closed_table(tmp_path, record, fault):
    original = (tmp_path / TABLE).read_bytes()
    entry = f'    "{OLD}",\n'.encode()
    changed = {
        "added": original.replace(entry, entry + b'    "tests/z.py",\n'),
        "removed": original.replace(entry, b""),
        "renamed": original.replace(entry, b'    "tests/unit/test_other.py",\n'),
        "malformed": original + b"=\n",
        "first-line": original.split(b"\n", 1)[1],
        "holder": original.replace(b"Nicholas", b"Other"),
        "version": original.replace(b"version = 1", b"version = 2"),
        "second-block": original + b"[[annotations]]\n",
        "duplicate": original.replace(entry, entry * 2),
        "same-line": original.replace(b",\n    ", b", ", 1),
        "unsorted": original.replace(entry, b"").replace(b"path = [\n", b"path = [\n" + entry),
        "pattern": original.replace(entry, b'    "tests/*",\n'),
    }
    if fault == "missing-file":
        (tmp_path / OLD).unlink()
    elif fault == "missing-table":
        (tmp_path / TABLE).unlink()
    else:
        _date(tmp_path)
        _put(tmp_path, TABLE, changed[fault])
    with pytest.raises(AssertionError, match="never add a path to REUSE.toml"):
        check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("shape", ["empty", "docstring-middle", "docstring-end", "renamed", "expression",
                                   "before-apache", "before-aegis", "before-empty"])
def test_new_file_needs_one_early_line(tmp_path, record, shape):
    if not shape.startswith("before"):
        _date(tmp_path)
    if shape == "renamed":
        (tmp_path / OLD).rename(tmp_path / NEW)
    else:
        late = b"body\n" * 7 + b'"""' + AEGIS_LINE[2:-1] + b'"""\n'
        data = {"empty": b"", "docstring-middle": late + b"body\n" * 7, "docstring-end": late,
                "expression": f"# {_ID}{EXPRESSION}\n".encode(), "before-apache": APACHE_LINE,
                "before-aegis": AEGIS_LINE, "before-empty": b""}
        _put(tmp_path, NEW, data[shape])
    with pytest.raises(AssertionError, match=NEW) as error:
        check_licence_record(tmp_path, pins=record)
    assert _ID.strip() in str(error.value) and "New files" in str(error.value)


@pytest.mark.parametrize("change", ["ordinary", "rewrite", "replacement", "returned", "still-labelled",
                                    "hidden", "returned-hidden", "missing-line", "early"])
def test_existing_file_decisions(tmp_path, record, change):
    if change != "early":
        _date(tmp_path)
    if change not in ("ordinary", "rewrite"):
        _row(tmp_path, OLD)
    if change in ("returned", "returned-hidden", "still-labelled"):
        _put(tmp_path, DECISION, b"Returned to the Apache Layer: corrected\n")
    data = {"ordinary": BODY + b"added\n", "rewrite": b"fresh\n" * 1024, "returned": b"back\n",
            "hidden": b"#" + AEGIS_LINE, "returned-hidden": b"#" + AEGIS_LINE, "missing-line": b""}
    _put(tmp_path, OLD, data.get(change, AEGIS_LINE + b"new\n"))
    if change in ("ordinary", "rewrite", "replacement", "returned"):
        layers = check_licence_record(tmp_path, pins=record)
        assert layers[OLD] == (ASAL_ID if change == "replacement" else APACHE_ID)
    else:
        with pytest.raises(AssertionError, match=OLD):
            check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("fault", ["approval", "reviewer", "counsel", "blank-reason", "commit", "tree",
                                   "missing-decision", "outside-docs", "parent", "duplicate"])
def test_register_requires_evidence(tmp_path, record, fault):
    _date(tmp_path)
    _put(tmp_path, OLD, AEGIS_LINE)
    options = {"approval": {"approval": ""}, "reviewer": {"reviewer": " "},
               "counsel": {"counsel": "not required"}, "blank-reason": {"counsel": "not required:"},
               "commit": {"commit": "a"}, "tree": {"tree": "z" * 40},
               "missing-decision": {"decision": "docs/missing.md"}, "outside-docs": {"decision": OLD},
               "parent": {"decision": "docs/../" + OLD}}
    _row(tmp_path, OLD, **options.get(fault, {}))
    if fault == "duplicate":
        _row(tmp_path, OLD)
    with pytest.raises(AssertionError, match="reclassification-register|decision|two rows"):
        check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("evidence", ["no-row", "absent", "wrong-holder", "empty", "agreement", "replaced"])
def test_notice_holder_decision(tmp_path, record, evidence):
    _date(tmp_path)
    _put(tmp_path, HELD, AEGIS_LINE)
    if evidence != "no-row":
        _row(tmp_path, HELD)
    lines = {"wrong-holder": "Holder agreement: Other: ref", "empty": "Holder agreement: Joe Seney: ",
             "agreement": "Holder agreement: Joe Seney: letter", "replaced": "Holder content replaced: Joe Seney: note"}
    _put(tmp_path, DECISION, lines.get(evidence, "Decision").encode())
    if evidence in ("agreement", "replaced"):
        assert check_licence_record(tmp_path, pins=record)[HELD] == ASAL_ID
    else:
        with pytest.raises(AssertionError, match=HELD):
            check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("name", ["docs/n.tsv", "docs/n.jsonl", "docs/n.json", "docs/n.bin",
                                  "tests/fixtures/n.py"])
@pytest.mark.parametrize("shape", ["valid", "without", "inline", "hidden", "double"])
def test_noncomment_files(tmp_path, record, name, shape):
    _date(tmp_path)
    payload = b"\xff\n" if name.endswith(".bin") else b"{}\n"
    _put(tmp_path, name, payload + {"inline": APACHE_LINE, "hidden": b"%" + AEGIS_LINE}.get(shape, b""))
    if shape != "without":
        _put(tmp_path, name + ".license", AEGIS_LINE)
    if shape == "double":
        _put(tmp_path, name + ".license.license", APACHE_LINE)
    if shape == "valid":
        assert check_licence_record(tmp_path, pins=record)[name] == ASAL_ID
    else:
        with pytest.raises(AssertionError, match=re.escape(name)):
            check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("shape", ["orphan", "python", "no-row", "registered", "returned"])
def test_neighbour_ownership(tmp_path, record, shape):
    _date(tmp_path)
    name = {"orphan": "docs/missing.json", "python": OLD}.get(shape, RAW)
    if shape in ("registered", "returned"):
        _row(tmp_path, name)
    if shape == "returned":
        _put(tmp_path, DECISION, b"Returned to the Apache Layer: corrected\n")
    _put(tmp_path, name + ".license", APACHE_LINE if shape == "returned" else AEGIS_LINE)
    if shape in ("registered", "returned"):
        assert check_licence_record(tmp_path, pins=record)[name] == (APACHE_ID if shape == "returned" else ASAL_ID)
    else:
        with pytest.raises(AssertionError, match="neighbour"):
            check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("fault", ["valid", "version", "hash", "email", "time", "day", "blank"])
def test_acceptance_record(tmp_path, record, fault):
    _date(tmp_path)
    fields = ["person", "42", "link", "body", WHEN, "ACT-1.0", APPROVED[CONTRIBUTOR_TERMS]]
    if fault != "valid":
        i, value = {"version": (5, "ACT-2"), "hash": (6, "a" * 64), "email": (3, "user@example.org"),
                    "time": (4, WHEN[:-1]), "day": (4, "2026-02-30T12:30:05Z"), "blank": (1, "")}[fault]
        fields[i] = value
    _append(tmp_path, ACCEPTANCES, fields)
    if fault == "valid":
        check_licence_record(tmp_path, pins=record)
    else:
        with pytest.raises(AssertionError, match=ACCEPTANCES):
            check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("case", ["valid", "R3", "unknown", "short", "twice", "time", "other-route"])
def test_cut_over_record(tmp_path, record, case):
    options = {"R3": {"route": "R3"}, "unknown": {"route": "R2"}, "short": {"commit": "a"},
               "time": {"time": "2026-01-01T25:00:00Z"}}
    _date(tmp_path, **options.get(case, {}))
    if case == "twice":
        _date(tmp_path)
    if case == "other-route":
        _append(tmp_path, CUT_OVER, ("other", "R2", "b" * 40, WHEN, "item"))
    if case == "valid":
        check_licence_record(tmp_path, pins=record)
    else:
        with pytest.raises(AssertionError, match=CUT_OVER):
            check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("shape", ["right", "before", "inside", "late", "plain", "unclosed"])
def test_rule_front_matter(tmp_path, record, shape):
    from aegis_core.lifecycle.promotion import promote_rule

    _date(tmp_path)
    name = ".aegis/rules/traps/new-rule.md"
    front = b"---\nname: new-rule\ntype: trap\ntier: active\ndescription: Example\n---\n"
    line = f"<!-- {_ID}{ASAL_ID} -->\n".encode()
    choices = {"right": front + b"\n" + line, "before": line + front,
               "inside": front[:4] + line + front[4:], "late": front + b"body\n" + line,
               "plain": front + AEGIS_LINE, "unclosed": front[:-4] + line}
    _put(tmp_path, name, choices[shape] + b"body\n")
    if shape == "right":
        assert check_licence_record(tmp_path, pins=record)[name] == ASAL_ID
        result = promote_rule(tmp_path, "new-rule", force=True)
        assert result["status"] == "promoted"
        target = Path(result["target_path"]).relative_to(tmp_path).as_posix()
        assert target != name and line in (tmp_path / target).read_bytes().replace(b"\r\n", b"\n")
        assert check_licence_record(tmp_path, pins=record)[target] == ASAL_ID
    else:
        with pytest.raises(AssertionError, match="front matter"):
            check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("case", ["moved", "split", "attributed", "later", "apache", "short", "reviewed",
                                  "split-reviewed"])
def test_possible_moved_code(tmp_path, record, case):
    _date(tmp_path)
    if case == "later":
        _put(tmp_path, "aegis_core/later.py", APACHE_LINE + BODY)
        _put(tmp_path, OLD, b"other\n")
    if case == "attributed":
        _put(tmp_path, HELD, BODY)
        _put(tmp_path, OLD, b"other\n")
    length = {"short": 11, "split": 12, "split-reviewed": 12}.get(case, 24)
    body = b"\n\n".join(BODY.splitlines()[:length]).replace(b" = ", b"\t=  ")
    _put(tmp_path, NEW, (APACHE_LINE if case == "apache" else AEGIS_LINE) + body)
    if case in ("apache", "short", "reviewed", "split-reviewed"):
        reviewed = {NEW: "verified independent"} if case.endswith("reviewed") else {}
        check_licence_record(tmp_path, pins=record, reviewed=reviewed)
    else:
        with pytest.raises(AssertionError, match="possible moved code"):
            check_licence_record(tmp_path, pins=record)


def _repo(root, *args):
    result = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@l", "-c", "commit.gpgsign=false",
         "-c", "core.autocrlf=false", *args],
        cwd=root, capture_output=True, timeout=60, check=True)
    return result.stdout.decode("utf-8").strip()


def _commit(root):
    _repo(root, "add", "-A")
    _repo(root, "commit", "-qm", "fixture")
    return _repo(root, "rev-parse", "HEAD")


def _initial(root):
    _repo(root, "init", "-q")
    return _commit(root)


@pytest.mark.parametrize("case", ["valid", "wrong-tree", "absent-path", "absent-target", "absent-cut",
                                  "different-table", "not-ancestor", "untracked"])
def test_complete_history(tmp_path, record, case):
    _put(tmp_path, OLD, b"old\n")
    anchor = _initial(tmp_path)
    name = NEW if case == "absent-path" else OLD
    _put(tmp_path, name, AEGIS_LINE)
    if case == "different-table":
        _put(tmp_path, NEW, APACHE_LINE)
    commit = _commit(tmp_path)
    _date(tmp_path, {"absent-cut": "e" * 40, "different-table": commit}.get(case, anchor))
    target = {"absent-path": anchor, "absent-target": "b" * 40}.get(case, commit)
    if case == "not-ancestor":
        target = _repo(tmp_path, "commit-tree", "HEAD^{tree}", "-m", "independent")
    tree = "d" * 40 if case == "wrong-tree" else _repo(tmp_path, "rev-parse", (
        commit if case == "absent-target" else target) + "^{tree}")
    _row(tmp_path, name, target, tree)
    _commit(tmp_path)
    if case == "untracked":
        _put(tmp_path, NEW, b"temporary")
    if case in ("valid", "untracked"):
        assert check_licence_record(tmp_path, pins=record, anchor=anchor)[name] == ASAL_ID
    else:
        reason = {"wrong-tree": "wrong tree", "absent-path": "absent from", "absent-target": "missing commit",
                  "absent-cut": "missing commit", "different-table": "Cut-over tree", "not-ancestor": "ancestor"}
        with pytest.raises(AssertionError, match=reason[case]):
            check_licence_record(tmp_path, pins=record, anchor=anchor)


@pytest.mark.parametrize("case", ["relabel", "rename", "neighbour", "tab", "no-space", "never", "registered"])
def test_prior_apache_offer(tmp_path, record, case):
    anchor = _initial(tmp_path)
    _date(tmp_path, anchor)
    name = "docs/n.json" if case == "neighbour" else NEW
    label = name + ".license" if case == "neighbour" else name
    if case == "neighbour":
        _put(tmp_path, name, b"{}")
    body = b"unique material\n" * 20
    if case != "never":
        gap = {"tab": b":\t", "no-space": b":"}.get(case, b": ")
        _put(tmp_path, label, APACHE_LINE.replace(b": ", gap) + body)
        _commit(tmp_path)
    if case == "rename":
        name = label = "aegis_core/renamed.py"
        (tmp_path / NEW).rename(tmp_path / name)
    _put(tmp_path, label, AEGIS_LINE + body)
    target = _commit(tmp_path)
    if case == "registered":
        _row(tmp_path, name, target, _repo(tmp_path, "rev-parse", "HEAD^{tree}"))
        _commit(tmp_path)
    if case in ("never", "registered"):
        assert check_licence_record(tmp_path, pins=record, anchor=anchor)[name] == ASAL_ID
    else:
        with pytest.raises(AssertionError, match="needs a register row"):
            check_licence_record(tmp_path, pins=record, anchor=anchor)


@pytest.mark.parametrize("case", ["renamed", "reviewed", "empty-reason"])
def test_deleted_source_overlap(tmp_path, record, case):
    anchor = _initial(tmp_path)
    _date(tmp_path, anchor)
    (tmp_path / OLD).unlink()
    _put(tmp_path, NEW, AEGIS_LINE + BODY)
    _commit(tmp_path)
    if case == "reviewed":
        check_licence_record(tmp_path, pins=record, anchor=anchor, reviewed={NEW: "independent"})
    else:
        with pytest.raises(AssertionError, match="possible moved code"):
            check_licence_record(tmp_path, pins=record, anchor=anchor,
                          reviewed={NEW: " "} if case == "empty-reason" else {})


def test_shallow_clone_skips_only_history(tmp_path, record):
    anchor = _initial(tmp_path)
    _date(tmp_path, anchor)
    tip = _commit(tmp_path)
    clone = tmp_path / "clone"
    _repo(tmp_path, "clone", "--depth", "1", tmp_path.as_uri(), str(clone))
    assert _repo(clone, "rev-parse", "--is-shallow-repository") == "true"
    assert _repo(clone, "rev-parse", "HEAD") == tip
    check_licence_record(clone, pins=record, anchor=tip)
    _put(clone, OLD, AEGIS_LINE)
    with pytest.raises(AssertionError, match=OLD):
        check_licence_record(clone, pins=record, anchor=tip)


def test_missing_anchor_skips_only_history(tmp_path, record):
    _date(tmp_path)
    _row(tmp_path, OLD)
    _put(tmp_path, OLD, AEGIS_LINE)
    for init in (False, True):
        if init:
            _initial(tmp_path)
        assert check_licence_record(tmp_path, pins=record, anchor="d" * 40)[OLD] == ASAL_ID
    _put(tmp_path, OLD, b"")
    with pytest.raises(AssertionError, match=OLD):
        check_licence_record(tmp_path, pins=record, anchor="d" * 40)


def test_repository_snapshot_and_single_commit(tmp_path):
    paths = _listed(ROOT)
    if (ROOT / ".git").exists():
        new = _repo(ROOT, "ls-files", "-z", "--others", "--exclude-standard").split("\0")
        paths.update(set(new) & (_table(ROOT) | UNLISTED))
    for name in paths:
        _put(tmp_path, name, (ROOT / name).read_bytes())
    for init in (False, True):
        if init:
            _initial(tmp_path)
        _check_layers(tmp_path)
        check_licence_record(tmp_path)


@pytest.mark.parametrize("name,data", [
    ("rules/n.md", b""), ("skills/n/SKILL.md", b""), ("aegis_core/team_templates/n.py", b""),
    ("aegis_core/team_templates/n.json", b"{}"),
], ids=["rule", "skill", "template", "neighbour"])
def test_new_shipped_file_is_apache(tmp_path, record, name, data):
    _date(tmp_path)
    label = name + ".license" if data else name
    line = f"<!-- {_ID}%s -->\n" if name.endswith(".md") else f"# {_ID}%s\n"
    _put(tmp_path, name, data)
    _put(tmp_path, label, (line % APACHE_ID).encode())
    assert check_licence_record(tmp_path, pins=record)[name] == APACHE_ID
    _put(tmp_path, label, (line % ASAL_ID).encode())
    with pytest.raises(AssertionError, match=re.escape(name) + ": a new file in this folder is Apache-2.0"):
        check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("case", ["right", "differs", "missing", "expression", "hidden", "extra"])
@pytest.mark.parametrize("source,member,form,value,wrong", [
    ("rules/n.md", "aegis_core/_data/rules/n.md", "<!-- %s%s -->\n", APACHE_ID, ASAL_ID),
    ("aegis_core/n.py", "aegis_core/n.py", "# %s%s\n", ASAL_ID, APACHE_ID),
], ids=["rule", "module"])
def test_shipped_source(tmp_path, record, source, member, form, value, wrong, case):
    _date(tmp_path)
    line, other = ((form % (_ID, name)).encode() for name in (value, wrong))
    _put(tmp_path, source, line)
    layers = check_licence_record(tmp_path, pins=record)
    if case == "missing":
        member = member.replace("n.", "absent.")
    payload = {"differs": other, "hidden": line + b"%" + AEGIS_LINE, "extra": line + other}.get(case, line)
    if case == "right":
        assert check_package_licences(tmp_path, {member: payload}, layers) == {value}
    else:
        reason = {"missing": "no source file", "expression": "expression"}.get(case, "differs from")
        with pytest.raises(AssertionError, match=reason):
            check_package_licences(tmp_path, {member: payload}, layers,
                           expression=wrong if case == "expression" else EXPRESSION)


@pytest.mark.parametrize("words", ["Apache 2.0", "Aegis Source-Available License 1.0", "docs/licensing.md",
                                   EXPRESSION], ids=["apache", "aegis", "link", "project"])
def test_public_layer_summary(tmp_path, words):
    _copy_layer_tree(tmp_path)
    _check_layers(tmp_path)
    name = "pyproject.toml" if words == EXPRESSION else "README.md"
    data = (ROOT / name).read_bytes()
    assert words.encode() in data
    _put(tmp_path, name, data.replace(words.encode(), b"missing"))
    error = "pyproject.toml: wrong licence expression" if words == EXPRESSION else name
    with pytest.raises(AssertionError, match=re.escape(error)):
        _check_layers(tmp_path)


@pytest.mark.parametrize("opener,closer", [
    ("", ""), ("#", ""), ("//", ""), ("<!--", "-->"), ("--", ""), ("..", ""),
    ("/*", "*/"), ("*", ""), (";", ""), ('"""', '"""'), ("'''", "'''"),
], ids=["bare", "hash", "slashes", "html", "dash", "dots", "block", "star", "semi", "double", "single"])
@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16-le", "utf-16-be"])
def test_spdx_syntax(tmp_path, record, opener, closer, encoding):
    _date(tmp_path)
    bom = "" if encoding == "utf-8-sig" else "\ufeff"
    line = f"{bom} \t{opener} {_ID.lower()}Apache-2.0\t{closer}\t\r"
    # UTF-16 sources are R4 files. A genuine line in their bytes still counts.
    data = line.encode(encoding)
    _put(tmp_path, NEW, data)
    if encoding == "utf-8-sig":
        assert check_licence_record(tmp_path, pins=record)[NEW] == APACHE_ID
    else:
        _put(tmp_path, NEW + ".license", APACHE_LINE)
        with pytest.raises(AssertionError, match="inside"):
            check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("example", ["sentence", "assignment"])
def test_apache_example_is_not_a_line(tmp_path, record, example):
    _date(tmp_path)
    prefix = "example: " if example == "sentence" else 'example = "'
    _put(tmp_path, NEW, (prefix + _ID + "Apache-2.0").encode())
    with pytest.raises(AssertionError, match="one SPDX line"):
        check_licence_record(tmp_path, pins=record)


def test_other_publication_commit_must_exist(tmp_path, record):
    anchor = _initial(tmp_path)
    _append(tmp_path, CUT_OVER, ("other", "R3", "b" * 40, WHEN, "also published"))
    _commit(tmp_path)
    with pytest.raises(AssertionError, match="missing commit"):
        check_licence_record(tmp_path, pins=record, anchor=anchor)


def test_source_expression_without_build(tmp_path, record):
    _date(tmp_path)
    _put(tmp_path, NEW, AEGIS_LINE)
    project = tmp_path / "pyproject.toml"
    project.write_bytes(project.read_bytes().replace(EXPRESSION.encode(), APACHE_ID.encode()))
    with pytest.raises(AssertionError, match="expression"):
        check_licence_record(tmp_path, pins=record)


@pytest.mark.parametrize("name", ["aegis_guardrails.egg-info/new.py", "aegis_core/_data/skills/missing.md"])
def test_extra_archive_file_is_not_generated(tmp_path, record, name):
    _date(tmp_path)
    layers = check_licence_record(tmp_path, pins=record)
    with pytest.raises(AssertionError, match="no source file"):
        check_package_licences(tmp_path, {name: APACHE_LINE}, layers)


@pytest.mark.parametrize("fault", ["same-value", "same-place", "same-hidden"])
def test_archive_preserves_lines(tmp_path, record, fault):
    _date(tmp_path)
    _put(tmp_path, NEW, APACHE_LINE)
    layers = check_licence_record(tmp_path, pins=record)
    changed = {"same-value": APACHE_LINE.replace(b"# ", b"#\t"), "same-place": AEGIS_LINE,
               "same-hidden": b"REM " + AEGIS_LINE}
    with pytest.raises(AssertionError, match="differs from"):
        check_package_licences(tmp_path, {NEW: changed[fault]}, layers)


def test_tracked_outside_known_roots(tmp_path, record):
    _date(tmp_path)
    _put(tmp_path, "foreign.py", APACHE_LINE)
    _initial(tmp_path)
    with pytest.raises(AssertionError, match="known roots"):
        check_licence_record(tmp_path, pins=record)


def test_record_does_not_leak_between_checkouts(tmp_path, record):
    from concurrent.futures import ThreadPoolExecutor

    _date(tmp_path)
    other = tmp_path / "other"
    for name in _source_files(tmp_path):
        _put(other, name, (tmp_path / name).read_bytes())
    _put(tmp_path, NEW, AEGIS_LINE)
    _put(other, NEW, b"unlabelled")
    with ThreadPoolExecutor(max_workers=2) as pool:
        good, bad = [pool.submit(check_licence_record, path, pins=record) for path in (tmp_path, other)]
        assert good.result()[NEW] == ASAL_ID
        with pytest.raises(AssertionError, match=NEW):
            bad.result()
    _put(other, NEW, APACHE_LINE)
    assert check_licence_record(other, pins=record)[NEW] == APACHE_ID
