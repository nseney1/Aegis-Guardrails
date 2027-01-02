# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Compare packaged provisioning resources to their original bytes, also under python -I."""
from importlib import resources
import os
from pathlib import Path
import shutil
import sys
import sysconfig


ORIGINALS = Path(__file__).resolve().parents[3] / "tools" / "hierarchy_templates"
NOTICE = b"<!-- SPDX-License-Identifier: Apache-2.0 -->\n"
NEIGHBOUR = b"# SPDX-License-Identifier: Apache-2.0\n"
CATALOGS = ("builder", "front-door", "orchestrator", "reviewer")
ROLES = ("builder", "decider", "front-door", "integrator", "lane",
         "operator", "orchestrator", "reviewer", "root", "router")


def _read(root, name):
    # Compare the resolved place: Python 3.9 does not call a Windows folder junction a link.
    path = Path(root, name)
    assert path.resolve() == Path(root).resolve() / name, name
    return path.read_bytes()


def _compare(root):
    catalogs = tuple(f"claude-agents/assistants-{role}.json" for role in CATALOGS)
    for name in ("model-bindings.json", *catalogs):
        assert _read(root, name) == (ORIGINALS / name).read_bytes(), name
        assert _read(root, name + ".license") == NEIGHBOUR, name

    for role in ROLES:
        name = f"roles/{role}.md"
        payload = _read(root, name)
        assert payload.count(NOTICE) == 1 and payload.startswith(NOTICE), name
        assert payload[len(NOTICE):] == (ORIGINALS / name).read_bytes(), name

    for agent, lines in (("implementer", 7), ("reviewer", 25)):
        name = f"claude-agents/lane-{agent}.md"
        original = (ORIGINALS / name).read_bytes()
        header = b"".join(original.splitlines(keepends=True)[:lines])
        assert header.startswith(b"---\n") and header.endswith(b"\n---\n"), name
        payload = _read(root, name)
        assert payload.count(NOTICE) == 1 and payload.startswith(header + NOTICE), name
        assert payload[len(header) + len(NOTICE):] == original[len(header):], name


def _installed(site, package, checkout):
    """Say whether the package lies in a real purelib folder outside the checkout.

    A link into a checkout would show the same bytes without any wheel."""
    home = site.resolve()
    return not (site.is_symlink() or home == checkout or checkout in home.parents
                or Path(package).resolve() != home / "aegis_core" / "team_templates")


def test_team_provision_templates():
    _compare(resources.files("aegis_core.team_templates"))


def test_git_writes_the_resources_with_lf_on_every_system():
    rules = (ORIGINALS.parents[1] / ".gitattributes").read_text(encoding="utf-8").splitlines()
    for folder in ("/aegis_core/team_templates/**", "/tools/hierarchy_templates/**"):
        assert f"{folder} text eol=lf" in rules, folder


def test_a_linked_resource_is_not_an_installed_one(tmp_path):
    from tests.conftest import symlink_or_skip

    root, checkout = tmp_path.resolve(), ORIGINALS.parents[1]
    site = root / "site"
    package = site / "aegis_core" / "team_templates"
    shutil.copytree(checkout / "aegis_core" / "team_templates", package)
    assert _installed(site, package, checkout)
    _compare(package)
    assert not _installed(site, package, root) and not _installed(site, package, site)

    symlink_or_skip(site, root / "linked-site", target_is_directory=True)
    linked = root / "linked-site"
    assert not _installed(linked, linked / "aegis_core" / "team_templates", checkout)
    (root / "other" / "aegis_core").mkdir(parents=True)
    other = root / "other" / "aegis_core" / "team_templates"
    symlink_or_skip(package, other, target_is_directory=True)
    assert not _installed(root / "other", other, checkout)

    for name in ("model-bindings.json", "model-bindings.json.license", "claude-agents/lane-reviewer.md"):
        _refuses_linked(package, name, symlink_or_skip)
    _compare(package)


def _refuses_linked(package, name, link):
    held = package.parents[2] / "held"
    (package / name).rename(held)
    link(held, package / name)
    try:
        _compare(package)
    except AssertionError as error:
        assert str(error).startswith(name), error
    else:
        raise AssertionError(f"a linked {name} was accepted")
    (package / name).unlink()
    held.rename(package / name)


def _folder_link(target, link):
    """Use a junction on Windows, which needs no right of its own there, and a symlink elsewhere."""
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_a_linked_folder_is_not_an_installed_one(tmp_path):
    root, checkout = tmp_path.resolve(), ORIGINALS.parents[1]
    package = root / "site" / "aegis_core" / "team_templates"
    shutil.copytree(checkout / "aegis_core" / "team_templates", package)
    for name in ("roles", "claude-agents"):
        _refuses_linked(package, name, _folder_link)
    _compare(package)

    (root / "other" / "aegis_core").mkdir(parents=True)
    other = root / "other" / "aegis_core" / "team_templates"
    _folder_link(package, other)
    assert not _installed(root / "other", other, checkout)


if __name__ == "__main__":
    if not sys.flags.isolated or not __debug__ or len(sys.argv) != 2:
        sys.exit("Run with python -I, assertions enabled and one absolute purelib path")
    site = Path(sysconfig.get_path("purelib"))
    if not site.is_absolute() or Path(sys.argv[1]) != site:
        sys.exit("Expected this interpreter's absolute purelib path")
    try:
        package = resources.files("aegis_core.team_templates")
        if not _installed(site, package, ORIGINALS.parents[1]):
            sys.exit("Unexpected template package origin")
        _compare(package)
    except (AssertionError, ImportError, OSError):
        sys.exit("Missing or unequal provisioning resources")
