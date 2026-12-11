"""Public isolation command boundaries and Linux engine argv parity."""
from concurrent.futures import ThreadPoolExecutor
import importlib
import sys

import pytest

from aegis_core import team_isolation as core
from aegis_core import team_isolation_mounts as mounts
from tests.helpers_isolation_argv import HOME, IMAGE, ISOLATION, PROJECT, RUN, SOURCE, TABLE, observe


@pytest.fixture
def legacy():
    if not sys.platform.startswith("linux"):
        pytest.skip("legacy container argv requires Linux and native POSIX paths")
    return importlib.import_module("tools.hierarchy_container")


@pytest.mark.parametrize("engine", ["podman", "docker"])
def test_create_argv_matches_legacy_golden(engine, legacy):
    isolation = dict(ISOLATION, engine=engine, allow_unqualified=engine == "docker")
    rows = [dict(source=PROJECT, destination=PROJECT, rw=True)]
    expected = legacy.create_argv(isolation, run=RUN, mounts=rows, uid=0, gid=0, env={"LANG": "C"})
    assert core.create_argv(isolation, run=RUN, mounts=rows, uid=0, gid=0, env={"LANG": "C"},
                            host_table=TABLE, cpu_count=4, platform="linux", home=HOME,
                            observed=observe((PROJECT,), (HOME,)), owner_uid=0,
                            owner_homes=dict.fromkeys(("explicit", "ambient", "password"), HOME)) == expected


def test_other_argv_matches_legacy_and_keeps_empty_arguments(legacy):
    command = ["printf", "%s", ""]
    rows = [
        (core.exec_argv("docker", RUN, command, workdir=PROJECT, host_table=TABLE),
         legacy.exec_argv("docker", RUN, command, workdir=PROJECT)),
        (core.inspect_argv("podman", RUN), legacy.inspect_argv("podman", RUN)),
        (core.stop_argv("docker", RUN, timeout=7), legacy.stop_argv("docker", RUN, timeout=7)),
        (core.rm_argv("podman", RUN), legacy.rm_argv("podman", RUN)),
        (core.image_inspect_argv("docker", IMAGE), legacy.image_inspect_argv("docker", IMAGE)),
        (core.build_image_argv("podman", context=SOURCE, containerfile=SOURCE + "/Containerfile", tag="x"),
         legacy.build_image_argv("podman", context=SOURCE, containerfile=SOURCE + "/Containerfile", tag="x")),
    ]
    assert all(actual == expected for actual, expected in rows)
    assert rows[0][0][-1] == ""


@pytest.mark.parametrize(("builder", "args", "kwargs", "code"), [
    (core.inspect_argv, ("-engine", RUN), {}, "isolation_engine"),
    (core.image_inspect_argv, ("docker", "-image"), {}, "isolation_image"),
    (core.build_image_argv, ("podman",), {"context": SOURCE, "containerfile": "/file", "tag": "-tag"}, "image_tag"),
    (core.stop_argv, ("docker", RUN), {"timeout": True}, "stop_timeout"),
    (core.stop_argv, ("docker", RUN), {"timeout": 1 << 256}, "stop_timeout"),
    (core.exec_argv, ("docker", RUN, []), {"workdir": PROJECT, "host_table": TABLE}, "isolation_command"),
    (core.exec_argv, ("docker", RUN, ["-bad"]), {"workdir": PROJECT, "host_table": TABLE}, "isolation_command"),
    (core.exec_argv, ("docker", RUN, ["id", None]), {"workdir": PROJECT, "host_table": TABLE}, "isolation_command"),
])
def test_argv_refusals(builder, args, kwargs, code):
    with pytest.raises(mounts.IsolationRefusal, match="^" + code + "$"):
        builder(*args, **kwargs)


_BYTE_BUDGET = 1024 * 1024
_OPERAND_CODES = {"executable": "isolation_command", "image": "isolation_image", "tag": "image_tag"}
_LEGACY_OPERAND_REFUSALS = {
    "executable": {"invalid command executable", "command must not start with -", "invalid command argument"},
    "image": {"invalid image", "image must not start with -"},
    "tag": {"invalid image tag", "image tag must not start with -"},
}
# name, kind, argument, core accepts, legacy accepts, executable refusal override.
# The override is the command-document surrogate refusal. Image and tag use their operand code.
_OPERAND_SPECIMENS = (
    ("space", "scalar", 0x20, True, True, None),
    ("unit-separator", "scalar", 0x1F, False, True, None),
    ("tilde", "scalar", 0x7E, True, True, None),
    ("delete", "scalar", 0x7F, False, True, None),
    ("nbsp", "scalar", 0xA0, True, True, None),
    ("c1", "scalar", 0x9F, False, True, None),
    ("before-surrogate", "scalar", 0xD7FF, True, True, None),
    ("high-surrogate", "scalar", 0xD800, False, True, "document_invalid"),
    ("low-surrogate", "scalar", 0xDFFF, False, True, "document_invalid"),
    ("after-surrogate", "scalar", 0xE000, True, True, None),
    ("max-scalar", "scalar", 0x10FFFF, True, True, None),
    ("newline", "scalar", 0x0A, False, True, None),
    ("tab", "scalar", 0x09, False, True, None),
    ("nul", "scalar", 0x00, False, False, None),
    ("multiline", "text", "ok\nmore", False, True, None),
    ("embedded-dash", "text", "a-b", True, True, None),
    ("leading-dash", "text", "-a", False, False, None),
    ("length-4096", "repeat", 4096, True, True, None),
    ("length-4097", "repeat", 4097, False, False, None),
    ("empty", "repeat", 0, False, False, None),
)
# Trailing words are outside the operand domain. legacy_executable is the read-only oracle
# for the same text in the executable position.
_TRAILING_SPECS = (
    ("unit-separator", "scalar", 0x1F, "isolation_command", True),
    ("delete", "scalar", 0x7F, "isolation_command", True),
    ("c1", "scalar", 0x9F, "isolation_command", True),
    ("newline", "scalar", 0x0A, "isolation_command", True),
    ("multiline", "text", "ok\nmore", "isolation_command", True),
    ("tab", "scalar", 0x09, "isolation_command", True),
    ("leading-dash", "text", "-a", "isolation_command", False),
    ("past-executable-length", "repeat", 4097, "isolation_command", False),
    ("other-word-cap", "repeat", 16384, "isolation_command", False),
)


def _operand_cases():
    cases = []
    for surface in ("executable", "image", "tag"):
        for name, kind, argument, core_ok, legacy_ok, executable_code in _OPERAND_SPECIMENS:
            cases.append(pytest.param(
                surface, kind, argument, core_ok, legacy_ok, executable_code, id=surface + "-" + name))
    return cases


def _operand_text(kind, argument):
    if kind == "scalar":
        return chr(argument)
    if kind == "text":
        return argument
    if kind == "repeat":
        return "a" * argument
    raise AssertionError(kind)


def _operand_refusal_code(surface, executable_code):
    if surface == "executable" and executable_code is not None:
        return executable_code
    return _OPERAND_CODES[surface]


def _exec(command):
    return core.exec_argv("docker", RUN, command, workdir=PROJECT, host_table=TABLE)


def _legacy_exec(legacy, command):
    return legacy.exec_argv("docker", RUN, command, workdir=PROJECT)


def _create_command(command):
    rows = [dict(source=PROJECT, destination=PROJECT, rw=True)]
    return core.create_argv(
        ISOLATION, run=RUN, mounts=rows, host_table=TABLE, cpu_count=4, platform="linux", uid=0, gid=0,
        home=HOME, observed=observe((PROJECT,), (HOME,)), owner_uid=0,
        owner_homes=dict.fromkeys(("explicit", "ambient", "password"), HOME), command=command)


def _legacy_create(legacy, command):
    rows = [dict(source=PROJECT, destination=PROJECT, rw=True)]
    return legacy.create_argv(ISOLATION, run=RUN, mounts=rows, uid=0, gid=0, command=command)


def _core_surface(surface, value):
    if surface == "executable":
        return _exec([value])
    if surface == "image":
        return core.image_inspect_argv("docker", value)
    if surface == "tag":
        return core.build_image_argv(
            "podman", context=SOURCE, containerfile=SOURCE + "/Containerfile", tag=value)
    raise AssertionError(surface)


def _legacy_surface(legacy, surface, value):
    if surface == "executable":
        return _legacy_exec(legacy, [value])
    if surface == "image":
        return legacy.image_inspect_argv("docker", value)
    if surface == "tag":
        return legacy.build_image_argv(
            "podman", context=SOURCE, containerfile=SOURCE + "/Containerfile", tag=value)
    raise AssertionError(surface)


def _utf8_size(command):
    return sum(len(word.encode("utf-8")) for word in command)


def _utf8_command(extra_bytes):
    """ASCII command of exactly _BYTE_BUDGET + extra_bytes, inside the other caps."""
    tail = 16383 + extra_bytes
    command = ["x"] + ["a" * 16384] * 63 + ["b" * tail]
    return command


def _assert_kept(surface, argv, value):
    if surface == "image":
        assert argv == ["docker", "image", "inspect", value]
    elif surface == "tag":
        assert argv == ["podman", "build", "--file", SOURCE + "/Containerfile", "--tag", value, SOURCE]
    else:
        assert argv[0] == "docker" and argv[1] == "exec" and argv[-1] == value
    if "\n" in value and value.strip("\n"):
        for part in value.split("\n"):
            assert part not in argv


def _assert_core_refusal(call, code, payload):
    with pytest.raises(mounts.IsolationRefusal, match="^" + code + "$") as caught:
        call()
    refusal = caught.value
    assert refusal.args == (code,)
    assert refusal.code == code
    assert str(refusal) == code
    assert refusal.message == mounts.REFUSALS[code]
    if len(payload) >= 16:
        assert payload not in refusal.message
        assert payload not in str(refusal)
    return refusal


def _refuse_command(command, code):
    snapshot = list(command)
    _assert_core_refusal(lambda: _exec(command), code, snapshot[-1] if snapshot else "")
    assert list(command) == snapshot


def _command_outcome(command):
    snapshot = list(command)
    try:
        argv = _exec(command)
    except mounts.IsolationRefusal as exc:
        if list(command) != snapshot or exc.message != mounts.REFUSALS[exc.code] or str(exc) != exc.code:
            return "bad"
        if len(snapshot[-1]) >= 16 and snapshot[-1] in exc.message:
            return "echo"
        return exc.code
    if list(command) != snapshot or argv[-len(snapshot):] != snapshot:
        return "bad"
    return "ok"


def test_command_word_count_bound():
    """Invariant: core accepts 4096 command words and refuses 4097 with isolation_command.

    The count is applied before the per-word document cap. Both public command
    entry points share it. A refusal leaves the caller unchanged, repeats the
    same code, and a later valid command still succeeds. Concurrent calls stay isolated.
    """
    inside = ["cmd"] + ["w"] * 4095
    outside = inside + ["w"]
    mixed = inside + ["b" * 16385]
    assert len(inside) == 4096 and len(outside) == 4097 and len(mixed) == 4097
    assert _utf8_size(outside) < _BYTE_BUDGET
    assert mounts.MAX_DOCUMENT_BYTES == _BYTE_BUDGET

    assert _exec(inside)[-4096:] == inside
    assert _exec(tuple(inside))[-4096:] == inside
    assert _create_command(inside)[-4096:] == inside
    for command in (outside, tuple(outside), mixed):
        _refuse_command(command, "isolation_command")
        _refuse_command(command, "isolation_command")
    _assert_core_refusal(lambda: _create_command(outside), "isolation_command", "w")
    assert _create_command(None)[-2:] == ["/bin/sleep", "infinity"]
    assert _exec(["cmd"])[-1] == "cmd"
    assert inside == ["cmd"] + ["w"] * 4095

    samples = [inside, outside, mixed, tuple(inside)]
    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(_command_outcome, samples * 2)) == [
            "ok", "isolation_command", "isolation_command", "ok"] * 2


def test_command_word_count_legacy_oracle(legacy):
    """Legacy has no word cap. Inside 4096, both builders return the same argv."""
    inside = ["cmd"] + ["w"] * 4095
    outside = inside + ["w"]
    assert _exec(inside) == _legacy_exec(legacy, inside)
    assert _exec(tuple(inside)) == _legacy_exec(legacy, tuple(inside))
    assert _create_command(inside) == _legacy_create(legacy, inside)
    assert _legacy_exec(legacy, outside)[-len(outside):] == outside
    assert _legacy_create(legacy, outside)[-len(outside):] == outside
    _refuse_command(outside, "isolation_command")


def test_command_executable_length_bound():
    """Invariant: the executable is at most 4096 characters, then the shared 16384 string cap.

    Lengths 4097 through 16384 refuse as isolation_command. Length 16385 hits the
    document string cap first and refuses as document_size. The caller is unchanged,
    the refusal repeats, and a later valid command succeeds.
    """
    inside = ["a" * 4096]
    outside = ["a" * 4097]
    at_string_cap = ["a" * 16384]
    past_string_cap = ["a" * 16385]
    assert _exec(inside)[-1] == inside[0]
    assert _create_command(inside)[-1] == inside[0]
    for command, code in ((outside, "isolation_command"), (at_string_cap, "isolation_command"),
                          (past_string_cap, "document_size")):
        _refuse_command(command, code)
        _refuse_command(command, code)
    _assert_core_refusal(lambda: _create_command(outside), "isolation_command", outside[0])
    assert _exec(["cmd"])[-1] == "cmd"
    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(_command_outcome, [inside, outside, past_string_cap] * 2)) == [
            "ok", "isolation_command", "document_size"] * 2


def test_command_executable_length_legacy_oracle(legacy):
    """Legacy text() also caps the executable at 4096. The argv matches on the inside edge."""
    inside = ["a" * 4096]
    assert _exec(inside) == _legacy_exec(legacy, inside)
    assert _create_command(inside) == _legacy_create(legacy, inside)
    for word in ("a" * 4097, "a" * 16384, "a" * 16385):
        with pytest.raises(ValueError, match="^invalid command executable$") as caught:
            _legacy_exec(legacy, [word])
        assert word not in str(caught.value)


def test_command_other_word_length_bound():
    """Invariant: a non-executable word may pass 4096 characters and stops at 16384.

    16384 is accepted. 16385 is document_size, including when that word is not the
    executable. The refusal does not echo the word, repeats, and a later command succeeds.
    """
    inside = ["cmd", "b" * 16384]
    outside = ["cmd", "b" * 16385]
    past_executable = ["cmd", "c" * 4097]
    assert len(inside[1]) == 16384 and len(outside[1]) == 16385
    assert _exec(inside)[-2:] == inside
    assert _exec(past_executable)[-2:] == past_executable
    assert _create_command(inside)[-2:] == inside
    _refuse_command(outside, "document_size")
    _refuse_command(outside, "document_size")
    _assert_core_refusal(lambda: _create_command(outside), "document_size", outside[1])
    assert outside[1] == "b" * 16385
    assert _exec(["cmd", "ok"])[-2:] == ["cmd", "ok"]
    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(_command_outcome, [inside, outside, past_executable] * 2)) == [
            "ok", "document_size", "ok"] * 2


def test_command_other_word_length_legacy_oracle(legacy):
    """Legacy accepts a 16385-character trailing word and matches core inside that cap."""
    inside = ["cmd", "b" * 16384]
    outside = ["cmd", "b" * 16385]
    past_executable = ["cmd", "c" * 4097]
    assert _exec(inside) == _legacy_exec(legacy, inside)
    assert _exec(past_executable) == _legacy_exec(legacy, past_executable)
    assert _create_command(inside) == _legacy_create(legacy, inside)
    assert _legacy_exec(legacy, outside)[-2:] == outside
    assert _legacy_create(legacy, outside)[-2:] == outside
    _refuse_command(outside, "document_size")
    with pytest.raises(ValueError, match="^invalid command executable$") as caught:
        _legacy_exec(legacy, ["b" * 16385])
    assert "b" * 16 not in str(caught.value)


def test_command_utf8_budget():
    """Invariant: command strings share a 1 MiB UTF-8 budget, counted in bytes.

    An ASCII command of exactly 1048576 bytes is accepted. One more ASCII byte is
    document_size. Widening one character to U+00A0 keeps the character count and
    still refuses, so the budget is bytes. The caller is unchanged and a later
    command succeeds. Concurrent inside and outside calls stay isolated.
    """
    assert mounts.MAX_DOCUMENT_BYTES == _BYTE_BUDGET
    inside = _utf8_command(0)
    outside = _utf8_command(1)
    widened = list(inside)
    widened[-1] = "\u00a0" + inside[-1][1:]
    assert _utf8_size(inside) == _BYTE_BUDGET
    assert _utf8_size(outside) == _BYTE_BUDGET + 1
    assert sum(len(word) for word in widened) == _BYTE_BUDGET
    assert _utf8_size(widened) == _BYTE_BUDGET + 1
    assert len(inside) <= 4096 and max(len(word) for word in outside) <= 16384
    assert _exec(inside)[-len(inside):] == inside
    owned = list(outside)
    _refuse_command(owned, "document_size")
    _refuse_command(owned, "document_size")
    _refuse_command(widened, "document_size")
    assert owned == outside
    assert _exec(["cmd"])[-1] == "cmd"
    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(_command_outcome, [inside, outside, widened])) == [
            "ok", "document_size", "document_size"]


def test_command_utf8_budget_legacy_oracle(legacy):
    """Legacy has no aggregate byte budget. Inside the budget the argv matches."""
    inside = _utf8_command(0)
    outside = _utf8_command(1)
    widened = list(inside)
    widened[-1] = "\u00a0" + inside[-1][1:]
    assert _exec(inside) == _legacy_exec(legacy, inside)
    assert _legacy_exec(legacy, outside)[-len(outside):] == outside
    assert _legacy_exec(legacy, widened)[-len(widened):] == widened
    _refuse_command(outside, "document_size")


def test_stop_timeout_bit_length_bound():
    """Invariant: a positive stop timeout may use at most 128 bits.

    (2**128) - 1 is accepted and rendered as one argv word. 2**128 is stop_timeout.
    The refusal does not echo the integer, repeats, and a later timeout succeeds.
    The existing broader refusal cases stay in test_argv_refusals.
    """
    inside = (1 << 128) - 1
    outside = 1 << 128
    assert inside.bit_length() == 128 and outside.bit_length() == 129
    argv = core.stop_argv("docker", RUN, timeout=inside)
    assert argv[argv.index("--time") + 1] == str(inside)
    assert "\n" not in argv[argv.index("--time") + 1]
    _assert_core_refusal(lambda: core.stop_argv("docker", RUN, timeout=outside), "stop_timeout", str(outside))
    _assert_core_refusal(lambda: core.stop_argv("docker", RUN, timeout=outside), "stop_timeout", str(outside))
    retried = core.stop_argv("docker", RUN, timeout=10)
    assert retried[retried.index("--time") + 1] == "10"
    again = core.stop_argv("docker", RUN, timeout=inside)
    assert again == argv

    def once(timeout):
        try:
            built = core.stop_argv("docker", RUN, timeout=timeout)
        except mounts.IsolationRefusal as exc:
            if str(timeout) in exc.message or exc.message != mounts.REFUSALS[exc.code]:
                return "echo"
            return exc.code
        text = built[built.index("--time") + 1]
        return "ok" if text == str(timeout) and "\n" not in text else "bad"

    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(once, [inside, outside, 10] * 2)) == ["ok", "stop_timeout", "ok"] * 2


def test_stop_timeout_bit_length_legacy_oracle(legacy):
    """Legacy accepts any positive int. Inside 128 bits the argv matches."""
    inside = (1 << 128) - 1
    outside = 1 << 128
    assert core.stop_argv("docker", RUN, timeout=inside) == legacy.stop_argv("docker", RUN, timeout=inside)
    legacy_argv = legacy.stop_argv("docker", RUN, timeout=outside)
    assert legacy_argv[legacy_argv.index("--time") + 1] == str(outside)
    assert "\n" not in legacy_argv[legacy_argv.index("--time") + 1]
    _assert_core_refusal(lambda: core.stop_argv("docker", RUN, timeout=outside), "stop_timeout", str(outside))


@pytest.mark.parametrize(
    ("surface", "kind", "argument", "core_ok", "_legacy_ok", "executable_code"), _operand_cases())
def test_operand_domain_boundary(surface, kind, argument, core_ok, _legacy_ok, executable_code):
    """Invariant: executable, image and tag use the ordinary-scalar operand domain.

    Just inside the scalar, length and dash edges the value is one argv word.
    Just outside, core refuses with that surface's code and does not join a
    newline into one line. A surrogate executable is document_invalid because the
    command document scan runs first. The caller list is unchanged and a refusal
    retries with an ordinary value.
    """
    value = _operand_text(kind, argument)
    command = [value]
    snapshot = list(command)

    def call():
        if surface == "executable":
            return _exec(command)
        return _core_surface(surface, value)

    if core_ok:
        _assert_kept(surface, call(), value)
    else:
        _assert_core_refusal(call, _operand_refusal_code(surface, executable_code), value)
        _assert_kept(surface, _core_surface(surface, "cmd"), "cmd")
    if surface == "executable":
        assert command == snapshot


@pytest.mark.parametrize(
    ("surface", "kind", "argument", "core_ok", "legacy_ok", "executable_code"), _operand_cases())
def test_operand_domain_legacy_oracle(legacy, surface, kind, argument, core_ok, legacy_ok, executable_code):
    """Legacy keeps length, NUL and leading-dash rules and accepts the stricter scalar outsides."""
    value = _operand_text(kind, argument)
    if core_ok:
        assert legacy_ok
        assert _core_surface(surface, value) == _legacy_surface(legacy, surface, value)
        return
    _assert_core_refusal(
        lambda: _core_surface(surface, value), _operand_refusal_code(surface, executable_code), value)
    if legacy_ok:
        _assert_kept(surface, _legacy_surface(legacy, surface, value), value)
        return
    with pytest.raises(ValueError) as caught:
        _legacy_surface(legacy, surface, value)
    assert str(caught.value) in _LEGACY_OPERAND_REFUSALS[surface]
    if len(value) >= 16:
        assert value not in str(caught.value)


def test_operand_domain_is_stable_under_concurrency():
    """Concurrent operand refusals and successes stay on their own codes."""
    cases = (
        ("executable", "\x20", "ok"),
        ("executable", "\x1f", "isolation_command"),
        ("executable", chr(0xD800), "document_invalid"),
        ("image", "\x7f", "isolation_image"),
        ("image", "ok\nmore", "isolation_image"),
        ("tag", "a" * 4096, "ok"),
        ("tag", "-a", "image_tag"),
        ("tag", "a" * 4097, "image_tag"),
    )

    def once(item):
        surface, value, expected = item
        try:
            argv = _core_surface(surface, value)
        except mounts.IsolationRefusal as exc:
            if exc.message != mounts.REFUSALS[exc.code] or (len(value) >= 16 and value in exc.message):
                return "echo"
            return exc.code
        if surface == "tag":
            kept = argv[argv.index("--tag") + 1] == value
        elif surface == "image":
            kept = argv == ["docker", "image", "inspect", value]
        else:
            kept = argv[-1] == value
        return "ok" if kept else "bad"

    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(once, cases * 2)) == [item[2] for item in cases] * 2


def _trailing_words():
    return [(name, _operand_text(kind, argument), code, legacy_executable)
            for name, kind, argument, code, legacy_executable in _TRAILING_SPECS]


def test_trailing_argv_words_skip_operand_limits():
    """Invariant: trailing words are not executable operands.

    A control, a newline, a leading dash, or a word longer than 4096 stays one
    trailing argv element. The same text in the executable position is refused
    and is not joined into a single line. A surrogate in any word remains
    document_invalid, and NUL in any word remains isolation_command.
    """
    for _name, word, code, _legacy_executable in _trailing_words():
        command = ["cmd", word]
        snapshot = list(command)
        argv = _exec(command)
        assert argv[-2:] == command and command == snapshot
        if "\n" in word and word.strip("\n"):
            for part in word.split("\n"):
                assert part not in argv
        _refuse_command([word], code)
        assert _exec(["cmd", "ok"])[-2:] == ["cmd", "ok"]
    for command in (["\ud800"], ["cmd", "\ud800"], ["cmd", "\udfff"]):
        _refuse_command(command, "document_invalid")
        _refuse_command(command, "document_invalid")
    _refuse_command(["cmd", "\x00"], "isolation_command")

    def once(word):
        command = ["cmd", word]
        argv = _exec(command)
        return "ok" if argv[-1] == word and list(command) == ["cmd", word] else "bad"

    words = ["\x1f", "-a", "ok\nmore", "a" * 4097]
    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(once, words * 2)) == ["ok"] * 8


def test_trailing_argv_words_legacy_oracle(legacy):
    """Legacy matches core for accepted trailing words and still accepts scalar outsides as the executable."""
    for _name, word, code, legacy_executable in _trailing_words():
        command = ["cmd", word]
        assert _exec(command) == _legacy_exec(legacy, command)
        _refuse_command([word], code)
        if legacy_executable:
            assert _legacy_exec(legacy, [word])[-1] == word
            continue
        with pytest.raises(ValueError) as caught:
            _legacy_exec(legacy, [word])
        assert str(caught.value) in _LEGACY_OPERAND_REFUSALS["executable"]
        if len(word) >= 16:
            assert word not in str(caught.value)
    for command in (["\ud800"], ["cmd", "\ud800"], ["cmd", "\udfff"]):
        assert _legacy_exec(legacy, command)[-len(command):] == list(command)
        _refuse_command(command, "document_invalid")
    with pytest.raises(ValueError, match="^invalid command argument$"):
        _legacy_exec(legacy, ["cmd", "\x00"])
    _refuse_command(["cmd", "\x00"], "isolation_command")
