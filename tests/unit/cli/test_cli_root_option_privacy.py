"""The public entry points refuse invalid root options with fixed bytes."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib

import pytest

from aegis_cli.cli import _build_parser, main
from aegis_cli.registry import get_default_registry


ROOT_REFUSAL = "aegis: error: invalid root option (next action: aegis --help)\n"


def test_root_option_privacy(capsys):
    parser = _build_parser()
    parser.add_argument("--workspace-label")
    commands = get_default_registry().list_commands()
    suffixes = [[name, "--help"] for command in commands for name in (command.name, *command.aliases)]
    suffixes += [
        [], ["--help"], ["--version"], ["audit"], ["system", "doctor"],
        ["team", "qualify", "host", "codex"], ["team", "model"], ["team", "queue", "list"],
        ["team", "mail"], ["team", "board"], ["msg", "verify", "REF"],
    ]
    cases = [(main, ["--nope=CANARY", *suffix]) for suffix in suffixes]
    for parse in (main, parser.parse_args, parser.parse_known_args):
        cases += [(parse, argv) for argv in (
            ["--json=CANARY", "status"], ["--plain=", "status"],
            ["--version=CANARY", "scan"], ["--help=CANARY", "status"],
            ["-hCANARY", "status"], ["-h=CANARY", "status"], ["-hh=CANARY", "status"],
            ["--workspace"], ["--workspace", "--help"], ["--workspace", "--", "status"],
            ["--workspace", "team", "--nope=CANARY", "status"],
            ["--work=team", "--nope=CANARY", "status"],
            ["--=CANARY", "status"], ["--help", "--nope=CANARY"],
            ["--version", "--nope=CANARY"], ["--nope", "CANARY", "--", "status"],
        )]
    # The added root option makes --work genuinely ambiguous in direct parser calls.
    cases += [(parse, ["--work", "CANARY", "status"])
              for parse in (parser.parse_args, parser.parse_known_args)]
    failures = []
    for parse, argv in cases:
        try:
            result = parse(argv)
        except SystemExit as error:
            result = error.code
        else:
            result = "returned instead of exiting"
        output = capsys.readouterr()
        if result != 2 or output != ("", ROOT_REFUSAL):
            failures.append((parse.__name__, argv, result, output.out[:80], output.err.splitlines()[-1:]))
    assert failures == []

    def refuse(argv):
        with pytest.raises(SystemExit) as caught:
            main(argv)
        return caught.value.code

    concurrent = (["--json=" + "x" * (1024 * 1024), "team", "model"],
                  ["--nope=CANARY\nextra line", "msg", "read", "REF"])
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(refuse, concurrent, timeout=10)) == [2, 2]
    assert capsys.readouterr() == ("", ROOT_REFUSAL * 2)

    # Retry using the parser that refused the ambiguous option.
    assert parser.parse_args(["--workspace=team", "status"]).workspace == "team"

    for option, expected in (
        ("--help", "559072a0a51bb8c250e2126097f495babc2f99897f9bdf496afab537aff5f52a"),
        ("--version", "de04e75008609206d6b39691832398bdef169900d75d10e895a774b813702bf6"),
    ):
        with pytest.raises(SystemExit) as caught:
            main([option])
        assert caught.value.code == 0
        output = capsys.readouterr()
        assert output.err == ""
        assert hashlib.sha256(output.out.encode("utf-8")).hexdigest() == expected

    parser = _build_parser()
    for operand, expected in (
        (["--work", "team"], "team"), (["--work=team"], "team"), (["--workspace", "-"], "-"),
        (["--workspace", "-1"], "-1"), (["--workspace", "-parent with space"], "-parent with space"),
        (["--workspace=--nope=CANARY"], "--nope=CANARY"), (["--workspace="], ""),
    ):
        assert parser.parse_args([*operand, "status"]).workspace == expected
    with pytest.raises(SystemExit) as caught:
        parser.parse_args(["-hh"])
    assert caught.value.code == 0
    assert capsys.readouterr().err == ""

    assert main(["audit"]) == 2
    assert capsys.readouterr() == ("", "aegis audit was removed in v4: use aegis doctor\n")
    for argv in (["--", "--nope=CANARY", "status"], ["status", "--nope=CANARY"]):
        with pytest.raises(SystemExit) as caught:
            main(argv)
        assert caught.value.code == 2
        output = capsys.readouterr()
        assert output.out == "" and output.err.startswith("usage: aegis")
