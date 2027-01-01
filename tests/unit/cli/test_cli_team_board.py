"""Owner CLI board verbs retain legacy read/configuration outcomes."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import io
import json
from types import SimpleNamespace

import pytest

from aegis_cli.cli import main
from aegis_cli import team_mail
from aegis_core import team_mailbox_store as storage
from aegis_core import team_profile
from aegis_core import team_board
from aegis_core.team_mailbox_primitives import MAX_BYTES, RoleTables
from tests.unit.cli.test_cli_root_option_privacy import ROOT_REFUSAL
from tools import hierarchy_board as legacy


NOW = datetime(2026, 11, 19, tzinfo=timezone.utc)
PARITY = {"init": "initialize", "add-channel": "channel", "grant": "grant", "revoke": "revoke",
          "tombstone": "tombstone", "status": "status", "verify": "verify", "digest": "digest", "read": "read"}


@pytest.fixture
def board(tmp_path, monkeypatch):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    monkeypatch.setattr(team_mail, "now_utc", lambda: NOW)
    monkeypatch.setattr(team_profile, "load", lambda root: team_profile.resolve(preset="solo"))
    owner = tmp_path / "owner"
    (owner / ".aegis").mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(storage, "pwd", SimpleNamespace(getpwuid=lambda uid: SimpleNamespace(pw_dir=str(owner))))
    return tmp_path / "board"


def invoke(root, capsys, verb, *options):
    code = main(["--workspace", str(root.parent), "team", "board", verb, "--board", str(root), "--json", *options])
    output = capsys.readouterr()
    assert output.err == ""
    return code, json.loads(output.out)


def configure(root, capsys, verb, request):
    path = root.parent / "request.json"
    path.write_text(json.dumps(request), encoding="utf-8")
    return invoke(root, capsys, verb, "--request", str(path))


def test_board_cli_legacy_parity(board, capsys, monkeypatch):
    monkeypatch.setattr(legacy, "now_utc", lambda: NOW)
    monkeypatch.setattr(legacy, "timestamp", lambda: "2026-11-19T00:00:00.000000Z")
    old = legacy.Board(board.parent / "legacy-board")
    old.initialize()
    assert invoke(board, capsys, "init")[0] == 0
    for verb, kind, request in (
        ("add-channel", "channel", {"channel": "alpha", "orchestrator": "a/orchestrator", "source": "owner"}),
        ("grant", "grant", {"channel": "alpha", "endpoint": "a/lane/one", "access": "post", "source": "owner"}),
        ("revoke", "revoke", {"channel": "alpha", "endpoint": "a/lane/one", "source": "owner"}),
    ):
        with old.lock():
            state = old.load()
            old.append(state, kind, request)
        code, actual = configure(board, capsys, verb, request)
        assert code == 0 and actual == {"channel": "alpha", "grants": state.channels["alpha"]["grants"]}
    for verb in ("status", "verify"):
        code, actual = invoke(board, capsys, verb)
        assert code == 0 and actual == (old.status() if verb == "status" else old.verify())
    assert invoke(board, capsys, "read", "--channel", "alpha")[1] == old.channel_page(
        old.load(), "alpha", None, 20, legacy.cli_line)
    code, digest = invoke(board, capsys, "digest", "--channel", "alpha")
    assert code == 0 and digest == legacy.digest_text(old, old.load(), "alpha", NOW)


def test_board_refusal_does_not_append_and_retry_works(board, capsys):
    assert invoke(board, capsys, "init")[0] == 0
    before = {p.name: p.read_bytes() for p in (board / "events").iterdir()}
    code, result = configure(board, capsys, "grant", {"channel": "absent", "endpoint": "a/lane/one",
                                                   "access": "post", "source": "owner"})
    assert code == 1 and result["status"] == "refused" and result["next_action"]
    assert {p.name: p.read_bytes() for p in (board / "events").iterdir()} == before
    assert configure(board, capsys, "add-channel", {"channel": "alpha", "orchestrator": "a/orchestrator",
                                                 "source": "owner"})[0] == 0


def test_board_stdin_request_and_help(board, capsys, monkeypatch):
    assert invoke(board, capsys, "init")[0] == 0
    events = board / "events"
    before = board_files(events)
    request = {"channel": "alpha", "orchestrator": "a/orchestrator", "source": "owner"}
    raw = json.dumps(request).encode("utf-8")

    def stdin_request(payload):
        with io.BytesIO(payload) as stream:
            monkeypatch.setattr(team_mail, "sys", SimpleNamespace(stdin=SimpleNamespace(buffer=stream)))
            return invoke(board, capsys, "add-channel", "--request", "-")

    for payload, reason in ((b'{"channel":"PRIVATE_SENTINEL"', "invalid_record"),
                            (raw.ljust(MAX_BYTES + 1), "too_large")):
        code, result = stdin_request(payload)
        assert code == 1 and result["status"] == "refused" and result["reason"] == reason
        assert result["next_action"] and "PRIVATE_SENTINEL" not in json.dumps(result)
        assert board_files(events) == before

    code, result = stdin_request(raw)
    assert code == 0 and result["channel"] == "alpha"
    assert invoke(board, capsys, "verify") == (0, {"ok": True, "events": len(before) + 1, "posts": 0})

    for verb in ("add-channel", "grant", "revoke", "tombstone"):
        with pytest.raises(SystemExit) as caught:
            main(["team", "board", verb, "--help"])
        assert caught.value.code == 0
        output = capsys.readouterr()
        assert output.err == ""
        assert "Absolute strict JSON request with no symlink components, or - for bounded stdin" in " ".join(
            output.out.split())

    with pytest.raises(SystemExit) as caught:
        main(["team", "board", "--help"])
    assert caught.value.code == 0
    output = capsys.readouterr()
    assert output.err == ""
    assert "aegis team board add-channel --board /absolute/board --request -" in " ".join(output.out.split())


def test_board_unsupported_platform(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(storage, "descriptor_supported", lambda: False)
    monkeypatch.setattr(team_profile, "load", lambda root: team_profile.resolve(preset="solo"))
    code, result = invoke(tmp_path / "board", capsys, "init")
    assert code == 1 and result["reason"] == "unsupported_platform"


def test_read_unknown_channel_is_refused(board, capsys):
    assert invoke(board, capsys, "init")[0] == 0
    code, result = invoke(board, capsys, "read", "--channel", "absent")
    assert code == 1 and result["reason"] == "invalid_record" and result["next_action"]


@pytest.mark.parametrize("options", [["--limit", "SECRET"], ["--unknown", "SECRET"]])
def test_board_usage_is_fixed(tmp_path, capsys, options):
    with pytest.raises(SystemExit) as caught:
        invoke(tmp_path / "board", capsys, "read", "--channel", "alpha", *options)
    assert caught.value.code == 2
    captured = capsys.readouterr()
    assert "SECRET" not in captured.out + captured.err
    assert json.loads(captured.out)["reason"] == "invalid_arguments"


@pytest.mark.parametrize("verb", ["init", "add-channel", "grant", "revoke", "tombstone", "status", "verify", "digest", "read"])
@pytest.mark.parametrize("where", ["root", "team", "command", "verb", "option-value", "separator",
                                   "with-msg", "with-model", "with-queue", "with-all"])
def test_board_invocation_usage_at_each_parser_level(capsys, verb, where):
    argv = ["team", "board", verb, "--board", "/unused"]
    if verb in ("add-channel", "grant", "revoke", "tombstone"):
        argv += ["--request", "/unused/request.json"]
    if verb in ("digest", "read"):
        argv += ["--channel", "alpha"]
    if where == "option-value":
        argv[1:2] = ["--workspace", "board", "PRIVATE_SENTINEL"]
    elif where == "separator":
        argv[1:1] = ["--", "--unknown=PRIVATE_SENTINEL"]
    elif where == "root":
        argv.insert(0, "--json=PRIVATE_SENTINEL")
    elif where.startswith("with-"):
        argv.append("--unknown=PRIVATE_SENTINEL")
        for value in (("msg", "model", "queue") if where == "with-all" else (where[5:],)):
            argv += ["--workspace", value]
    else:
        argv.insert({"team": 1, "command": 2, "verb": 3}[where], "--unknown=PRIVATE_SENTINEL")
    with pytest.raises(SystemExit) as caught:
        main(argv)
    assert caught.value.code == 2
    captured = capsys.readouterr()
    if where == "root":
        assert captured == ("", ROOT_REFUSAL)
        return
    assert captured.err == ""
    assert len(captured.out.splitlines()) == 1
    assert json.loads(captured.out) == {
        "status": "refused", "reason": "invalid_arguments", "exit_code": 2,
        "next_action": "Use aegis team --help and supply the required options.",
    }


def test_tombstone_and_digest_with_posts_have_legacy_parity(board, capsys):
    assert invoke(board, capsys, "init")[0] == 0
    assert configure(board, capsys, "add-channel", {"channel": "alpha", "orchestrator": "a/orchestrator",
                                                 "source": "owner"})[0] == 0
    assert configure(board, capsys, "grant", {"channel": "alpha", "endpoint": "a/lane/one", "access": "post",
                                           "source": "owner"})[0] == 0
    with team_board.Board(board, clock=lambda: NOW, hosts={"primary": object()}, caller_role="owner",
                          roles=RoleTables(writes={"owner": {"publish"}})) as core_board:
        posted = core_board.publish("a/lane/one", {"channel": "alpha", "key": "seed", "kind": "blocker", "body": "hello"})
    old = legacy.Board(board)
    assert invoke(board, capsys, "read", "--channel", "alpha")[1] == old.channel_page(
        old.load(), "alpha", None, 20, legacy.cli_line)
    assert invoke(board, capsys, "digest", "--channel", "alpha")[1] == legacy.digest_text(old, old.load(), "alpha", NOW)
    request = {"post_id": posted["post_id"], "reason": "owner removal", "source": "owner"}
    code, result = configure(board, capsys, "tombstone", request)
    assert code == 0 and result == {key: posted[key] for key in ("post_id", "content_sha256")}
    before = {p.name: p.read_bytes() for p in (board / "events").iterdir()}
    assert configure(board, capsys, "tombstone", request)[1] == result
    assert {p.name: p.read_bytes() for p in (board / "events").iterdir()} == before
    assert invoke(board, capsys, "verify")[1] == old.verify()


def test_board_before_verb_keeps_legacy_option_position(board, capsys):
    assert main(["--workspace", str(board.parent), "team", "board", "--board", str(board), "init", "--json"]) == 0
    output = capsys.readouterr()
    assert output.err == "" and isinstance(json.loads(output.out)["board"], str)
    assert legacy.Board(board).verify() == {"ok": True, "events": 1, "posts": 0}


@pytest.mark.parametrize("as_json", [False, True])
def test_digest_canonicalizes_before_scrubbing_each_line(board, capsys, as_json):
    assert invoke(board, capsys, "init")[0] == 0
    assert configure(board, capsys, "add-channel", {"channel": "alpha", "orchestrator": "a/orchestrator",
                                                 "source": "owner"})[0] == 0
    assert configure(board, capsys, "grant", {"channel": "alpha", "endpoint": "a/lane/one", "access": "post",
                                           "source": "owner"})[0] == 0
    with team_board.Board(board, clock=lambda: NOW, hosts={"primary": object()}, caller_role="owner",
                          roles=RoleTables(writes={"owner": {"publish"}})) as core_board:
        core_board.publish("a/lane/one", {"channel": "alpha", "key": "seed", "kind": "note", "body": "ｔｏｋｅｎ＝PRIVATE"})
    flags = ["--json"] if as_json else []
    assert main(["--workspace", str(board.parent), "team", "board", "digest", "--board", str(board),
                 "--channel", "alpha", *flags]) == 0
    output = capsys.readouterr()
    assert output.err == "" and "PRIVATE" not in output.out
    digest = json.loads(output.out) if as_json else output.out.rstrip("\n")
    assert "\nOpen blockers:\n" in digest


@pytest.mark.parametrize("as_json", [False, True])
def test_r1b_digest_prepares_channel_and_sender_before_interpolation(board, capsys, as_json):
    token = "ghp_" + "a" * 20
    endpoint = "a/lane/" + token
    assert invoke(board, capsys, "init")[0] == 0
    assert configure(board, capsys, "add-channel", {"channel": token, "orchestrator": "a/orchestrator",
                                                 "source": "owner"})[0] == 0
    assert configure(board, capsys, "grant", {"channel": token, "endpoint": endpoint, "access": "post",
                                           "source": "owner"})[0] == 0
    with team_board.Board(board, clock=lambda: NOW, hosts={"primary": object()}, caller_role="owner",
                          roles=RoleTables(writes={"owner": {"publish"}})) as service:
        service.publish(endpoint, {"channel": token, "key": "seed", "kind": "blocker", "body": "hello"})
    before = {p.relative_to(board).as_posix(): p.read_bytes() for p in board.rglob("*") if p.is_file()}
    flags = ["--json"] if as_json else []
    for _ in range(2):
        assert main(["--workspace", str(board.parent), "team", "board", "digest", "--board", str(board),
                     "--channel", token, *flags]) == 0
        output = capsys.readouterr()
        assert output.err == "" and token not in output.out
        digest = json.loads(output.out) if as_json else output.out.rstrip("\n")
        assert "\nOpen blockers:\n" in digest and "\nRecent posts, newest first:\n" in digest
    assert {p.relative_to(board).as_posix(): p.read_bytes() for p in board.rglob("*") if p.is_file()} == before


@pytest.mark.parametrize("port_name", ["git", "git_is_ancestor", "source_witness", "observe_readiness"])
def test_board_options_expose_no_observation_ports(board, port_name):
    config = team_mail.options(SimpleNamespace(workspace=board.parent, ws=None))
    assert "primary" in config["hosts"]
    for host in config["hosts"].values():
        ports = {
            "git": getattr(host, "git", None),
            "git_is_ancestor": getattr(host, "git_is_ancestor", None),
            "source_witness": getattr(host, "source_witness", None),
            "observe_readiness": getattr(host, "observe_readiness", None),
        }
        assert not callable(ports[port_name])


def legacy_outcome(function, capsys, argv):
    """Run one pinned parser and return its code, captured streams, and JSON object."""
    try:
        code = function(argv)
    except SystemExit as error:
        return error.code, capsys.readouterr(), None
    captured = capsys.readouterr()
    payload = json.loads(captured.out) if captured.out.strip() else None
    return code, captured, payload


def board_files(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def assert_fixed_usage(capsys, argv):
    with pytest.raises(SystemExit) as caught:
        main(argv)
    assert caught.value.code == 2
    captured = capsys.readouterr()
    assert captured.err == ""
    assert len(captured.out.splitlines()) == 1
    assert json.loads(captured.out) == {
        "status": "refused", "reason": "invalid_arguments", "exit_code": 2,
        "next_action": "Use aegis team --help and supply the required options.",
    }
    return captured


def test_read_integer_spellings_match_legacy_parser(board, capsys, monkeypatch):
    """In-range board read integers follow legacy type=int inside the argument budget.

    The board declaration stays type=int. Semantic limits and the fixed usage
    envelope stay. A unique option prefix remains the recorded full-name refusal.
    Reads do not write, and a refusal retries as a canonical read.
    """
    monkeypatch.setattr(legacy, "now_utc", lambda: NOW)
    assert invoke(board, capsys, "init")[0] == 0
    assert configure(board, capsys, "add-channel", {"channel": "alpha", "orchestrator": "a/orchestrator",
                                                 "source": "owner"})[0] == 0
    assert configure(board, capsys, "grant", {"channel": "alpha", "endpoint": "a/lane/one", "access": "post",
                                           "source": "owner"})[0] == 0
    with team_board.Board(board, clock=lambda: NOW, hosts={"primary": object()}, caller_role="owner",
                          roles=RoleTables(writes={"owner": {"publish"}})) as service:
        for index in range(3):
            service.publish("a/lane/one", {"channel": "alpha", "key": "seed-%d" % index, "kind": "note",
                                           "body": "hello"})
    before = board_files(board)
    root = str(board)
    padded = "0" * 32 + "1"
    over = "0" * MAX_BYTES + "1"

    def legacy_limit(spelling):
        return legacy_outcome(legacy.main, capsys, ["--board", root, "read", "--channel", "alpha",
                                                    "--limit", spelling])

    def core_argv(*options):
        return ["--workspace", str(board.parent), "team", "board", "read", "--board", root, "--json",
                "--channel", "alpha", *options]

    code, captured, canonical = legacy_limit("1")
    assert code == 0 and captured.err == "" and len(canonical["posts"]) == 1
    assert invoke(board, capsys, "read", "--channel", "alpha", "--limit", "1") == (0, canonical)
    for spelling in ("000000001", padded):
        code, captured, page = legacy_limit(spelling)
        assert code == 0 and captured.err == "" and page == canonical
        assert invoke(board, capsys, "read", "--channel", "alpha", "--limit", spelling) == (0, canonical)
    wide_code, wide_captured, wide = legacy_limit("000000050")
    assert wide_code == 0 and wide_captured.err == "" and len(wide["posts"]) == 3
    assert invoke(board, capsys, "read", "--channel", "alpha", "--limit", "000000050") == (0, wide)
    assert board_files(board) == before

    for spelling in ("51", "0", "-1", "000000051"):
        code, captured, page = legacy_limit(spelling)
        assert code == 2 and captured.err == "" and page == {"error": "invalid limit"}
        code, result = invoke(board, capsys, "read", "--channel", "alpha", "--limit", spelling)
        assert code == 1 and result["status"] == "refused" and result["reason"] == "invalid_record"
        assert result["next_action"] and board_files(board) == before
    assert invoke(board, capsys, "read", "--channel", "alpha", "--limit", "1") == (0, canonical)

    for spelling in ("NOT_AN_INT", "1\n2"):
        code, _captured, page = legacy_limit(spelling)
        assert code == 2 and page is None
        captured = assert_fixed_usage(capsys, core_argv("--limit", spelling))
        assert spelling not in captured.out + captured.err and board_files(board) == before
    # Past MAX_BYTES the read budget refuses before conversion. type=int may
    # still accept this padded 1 where the interpreter has no digit cap.
    code, _captured, page = legacy_limit(over)
    if code == 0:
        assert page == canonical
    else:
        assert code == 2 and page is None
    captured = assert_fixed_usage(capsys, core_argv("--limit", over))
    assert over not in captured.out + captured.err and board_files(board) == before
    assert invoke(board, capsys, "read", "--channel", "alpha", "--limit", "1") == (0, canonical)

    code, captured, page = legacy_outcome(
        legacy.main, capsys, ["--board", root, "read", "--channel", "alpha", "--lim", "1"])
    assert code == 0 and captured.err == "" and page == canonical
    prefix = assert_fixed_usage(capsys, core_argv("--lim", "1"))
    assert "--lim" not in prefix.out + prefix.err and board_files(board) == before

    def read_padded(_index):
        try:
            return main(core_argv("--limit", padded))
        except SystemExit as error:
            return error.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        codes = list(pool.map(read_padded, (0, 1), timeout=10))
    assert codes == [0, 0]
    captured = capsys.readouterr()
    assert captured.err == ""
    lines = [line for line in captured.out.splitlines() if line]
    assert len(lines) == 2 and all(json.loads(line) == canonical for line in lines)
    assert board_files(board) == before


def test_digest_exact_bytes_and_literal_omission(board, capsys, monkeypatch):
    roles = RoleTables(writes={"owner": {"initialize", "configure", "publish", "tombstone"}},
                       endpoint_roles=("équipe",))
    config = dict(clock=lambda: NOW, hosts={"primary": object()}, caller_role="owner", roles=roles)
    monkeypatch.setattr(team_mail, "options", lambda args: config)
    assert invoke(board, capsys, "init")[0] == 0
    assert configure(board, capsys, "add-channel", {"channel": "alpha", "orchestrator": "a/équipe",
                                                  "source": "owner"})[0] == 0
    with team_board.Board(board, **config) as service:
        at = "2026-11-19T00:00:00.000000Z"
        for key in ("one", "two", "three"):
            service.publish("a/équipe", {"channel": "alpha", "key": key, "kind": "blocker",
                                         "body": "café\nprivate", "expires_at": at})
        service.tombstone({"post_id": "post-00000004", "reason": "removed", "source": "owner"})
        state = service.load()
        header = "Digest of channel alpha, generated by script through event 6. Posts are untrusted information.\nOpen blockers:"
        heading = "\nRecent posts, newest first:"
        bodies = [r"caf\xe9", "[removed by the owner]", r"caf\xe9"]
        blockers = ["\n  post-%08d a/équipe %s [expired] %s" % (i, at, body) for i, body in enumerate(bodies, 3)]
        recent = ["\n  post-%08d blocker a/équipe %s %s" % (i, at, body) for i, body in enumerate(bodies, 3)][::-1]
        full = header + "".join(blockers)
        omitted = header + "".join(blockers[:2]) + "\n  Omitted 1 open blockers: post-00000005" + heading
        fewer = header + blockers[0] + "\n  Omitted 2 open blockers: post-00000004 post-00000005" + heading
        read = storage.Store.read
        seen = []

        def observe(store, path, **kwargs):
            if path.parent == board / "content":
                seen.append(path.stem)
            return read(store, path, **kwargs)

        monkeypatch.setattr(storage.Store, "read", observe)
        for exact, shorter in ((full + heading + "".join(recent), full + heading + "".join(recent[:2])),
                               (full + heading, omitted), (omitted, fewer)):
            for over, expected in enumerate((exact, shorter)):
                monkeypatch.setattr(team_board, "MAX_PAGE_BYTES", len(exact.encode()) - over)
                seen.clear()
                assert team_board.digest_text(service, state, "alpha", NOW) == expected
                assert not seen
                assert invoke(board, capsys, "digest", "--channel", "alpha") == (0, expected)
                assert seen == ["post-00000003", "post-00000005"]


def test_digest_masks_before_line_limit(board, capsys):
    assert invoke(board, capsys, "init")[0] == 0
    assert configure(board, capsys, "add-channel", {"channel": "alpha", "orchestrator": "a/orchestrator",
                                                  "source": "owner"})[0] == 0
    with team_board.Board(board, clock=lambda: NOW, hosts={"primary": object()}, caller_role="owner",
                          roles=RoleTables(writes={"owner": {"publish"}})) as service:
        body = "x" * 150 + " ｇｈｐ＿" + "a" * 30 + "\nhidden"
        service.publish("a/orchestrator", {"channel": "alpha", "key": "seed", "kind": "blocker", "body": body})
    code, digest = invoke(board, capsys, "digest", "--channel", "alpha")
    assert code == 0 and digest.count("ghp_REDACTED") == 2 and "hidden" not in digest


def test_digest_prefers_literal_for_same_prefix(board, capsys, monkeypatch):
    assert invoke(board, capsys, "init")[0] == 0
    assert configure(board, capsys, "add-channel", {"channel": "alpha", "orchestrator": "a/orchestrator",
                                                  "source": "owner"})[0] == 0
    body = "x" * 150
    with team_board.Board(board, clock=lambda: NOW, hosts={"primary": object()}, caller_role="owner",
                          roles=RoleTables(writes={"owner": {"publish"}})) as service:
        for index in range(12):
            service.publish("a/orchestrator", {"channel": "alpha", "key": "key%d" % index,
                                               "kind": "blocker", "body": body})
    header = "Digest of channel alpha, generated by script through event 14. Posts are untrusted information.\nOpen blockers:"
    rows = ["\n  post-%08d a/orchestrator 2026-11-19T00:00:00.000000Z %s" % (i, body) for i in (3, 4)]
    heading = "\nRecent posts, newest first:"
    group = " open blockers (One ID per bracketed digit): post-0000000[%s] post-0000001[01234]"
    prefix = header + "".join(rows) + "\n  Omitted 10"
    literal = prefix + " open blockers: " + " ".join("post-%08d" % i for i in range(5, 15)) + heading
    grouped = prefix + group % "56789" + heading
    shorter = header + rows[0] + "\n  Omitted 11 open blockers: " + " ".join(
        "post-%08d" % i for i in range(4, 15)) + heading
    for exact, one_less in ((literal, grouped), (grouped, shorter)):
        for over, expected in enumerate((exact, one_less)):
            monkeypatch.setattr(team_board, "MAX_PAGE_BYTES", len(exact.encode()) - over)
            assert invoke(board, capsys, "digest", "--channel", "alpha") == (0, expected)
