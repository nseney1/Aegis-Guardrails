# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Compare the byte boundary with provisioning, replacing only its pinned read."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import hashlib
import json
import traceback

import pytest

from aegis_core import model_select, team_roles
from aegis_core.team_host_registry import TEAM_HOSTS
from tools import hierarchy_provision as legacy


MARKER = "private-policy-marker"
INVALID = "invalid_bindings"
ADMISSION = "binding_not_admitted"
PLANNED = "host_planned"


def encode(value):
    return json.dumps(value).encode()


@pytest.fixture
def oracle(tmp_path, monkeypatch):
    base = tmp_path / "empty"
    base.mkdir()
    path = tmp_path / "policy.json"
    path.write_bytes(legacy.MODEL_BINDINGS.read_bytes())

    def read(raw, host):
        monkeypatch.setattr("tools.hierarchy_provision.read_pinned_bindings", lambda setup, base: (path, raw))
        try:
            result = legacy.load_model_bindings({}, base)
        except legacy.BindingAdmissionError as error:
            assert str(error).startswith("binding_not_admitted: ")
            return ADMISSION
        except ValueError as error:
            assert type(error) is ValueError
            assert str(error).startswith(f"invalid model bindings {path}: ")
            assert str(error).endswith("; repair model-bindings.json")
            return INVALID
        if host is not None:
            try:
                legacy.require_selectable_host(result, host)
            except ValueError as error:
                assert type(error) is ValueError
                assert str(error) == "host is planned; Teams support is not qualified"
                return PLANNED
        return result[:3]

    return path, read


def check_tables(actual, expected, raw):
    assert actual == expected
    roles, hosts, digest = actual
    assert list(roles) == list(expected[0])
    assert list(hosts) == list(expected[1])
    assert set(roles) == team_roles.team_kinds()
    assert digest == hashlib.sha256(raw).hexdigest()


def check_error(api, raw, host, code):
    with pytest.raises(api.BindingRefusal) as caught:
        api.shipped_bindings(raw, host=host)
    error = caught.value
    assert isinstance(error, ValueError)
    assert (error.reason, error.code, error.next_action) == (code, code, "repair model-bindings.json")
    assert error.args == (code,) and str(error) == code
    assert error.__cause__ is error.__context__ is None
    trace = "".join(traceback.format_exception(type(error), error, error.__traceback__))
    assert MARKER not in trace + repr(error)


def malformed(raw, data):
    capped = raw.ljust(model_select.MAX_INPUT_BYTES)
    yield capped + b" "
    yield bytearray(raw)
    yield b"\xff" + raw
    yield b"\xef\xbb\xbf" + raw
    yield raw.decode().encode("utf-16")
    yield b'{"schema":' + encode(data["schema"]) + b"," + raw.lstrip()[1:]
    for literal in (b"NaN", b"1e400", b"9" * 128, b"9" * 129, b"[" * 10000 + b"]" * 10000):
        yield b'{"schema":' + literal + b',"roles":[],"hosts":[]}'


def broken_rows(data, active, band):
    rows = data["hosts"]
    yield dict(data, hosts=[r for r in rows if r["host"] != active["host"]])
    yield dict(data, hosts=[dict(r, served_aliases=["same-alias"]) if r["host"] == active["host"]
                            else r for r in rows])
    yield dict(data, roles=data["roles"][1:])
    wrong_order = deepcopy(data)
    next(r for r in wrong_order["roles"] if r["band"] == band)["band"]["floor"] = band["ceiling"]
    yield wrong_order
    yield dict(data, hosts=[dict(r, levels=dict(r["levels"], **{band["ceiling"]: None}))
                            if r is active else r for r in rows])


def test_shipped_policy(oracle, tmp_path, monkeypatch, capsys, caplog):
    from aegis_core import team_provision_bindings as api

    path, read = oracle
    raw = path.read_bytes()
    data = json.loads(raw)
    expected = read(raw, None)
    role = next(r for r in data["roles"] if r["band"]["default"] != r["band"]["ceiling"])
    band = role["band"]
    rows = data["hosts"]
    active = next(r for r in rows if r["host"] in TEAM_HOSTS and r["class"] == role["model_class"])
    planned = next(r["host"] for r in rows if r.get("host_status") == "planned")
    absent = "absent-kind"
    assert all(r["host"] != absent for r in rows)
    kinds = (None, active["host"], absent, planned)

    def unchanged():
        assert capsys.readouterr() == ("", "")
        assert not caplog.records
        assert set(tmp_path.rglob("*")) == {path, tmp_path / "empty"}
        assert path.read_bytes() == raw

    def accept(source, host=None):
        reference = read(source, host)
        actual = api.shipped_bindings(source, host=host)
        check_tables(actual, reference, source)
        unchanged()
        return actual

    def refuse(source, code=INVALID, host=None):
        if type(source) is bytes:
            assert read(source, host) == code
        check_error(api, source, host, code)
        unchanged()
        check_tables(api.shipped_bindings(raw), expected, raw)
        unchanged()

    first = accept(raw)
    assert accept(raw + b" \n")[2] != first[2]
    first[0][role["kind"]]["band"].clear()
    first[1][active["host"], active["class"]]["levels"].clear()
    assert accept(raw) == expected
    accept(raw.ljust(model_select.MAX_INPUT_BYTES))
    for source in malformed(raw, data):
        refuse(source)

    def unexpected_open(*args, **kwargs):
        pytest.fail("policy string dispatched as a path")

    monkeypatch.setattr("aegis_core.model_select._open_regular", unexpected_open)
    for value in (str(path), None, [], dict(data, schema="wrong"), dict(data, roles={}), {**data, MARKER: 1}):
        refuse(encode(value))
    for broken in broken_rows(data, active, band):
        for host in kinds:
            for padding in (b"", b" "):
                refuse(encode(broken) + padding, INVALID, host)

    for edge, state in (("default", "unprobed"), ("ceiling", "rejected")):
        changed = deepcopy(data)
        row = changed["hosts"][rows.index(active)]
        row["admission"][band[edge]] = state
        row["served_aliases"] = [MARKER]
        mixed = dict(changed, hosts=changed["hosts"] + [row])
        for host in kinds:
            for padding in (b"", b" "):
                refuse(encode(changed) + padding, ADMISSION, host)
                refuse(encode(mixed) + padding, INVALID, host)

    for padding in (b"", b" "):
        for host in kinds:
            if host == planned:
                refuse(raw + padding, PLANNED, host)
            else:
                accept(raw + padding, host)
            refuse(b"{" + padding, INVALID, host)

    with ThreadPoolExecutor(max_workers=4) as pool:
        pending = [pool.submit(check_error, api, source, planned, code) for source, code in (
            (encode(mixed), INVALID), (encode(changed), ADMISSION), (raw, PLANNED))]
        valid = pool.submit(api.shipped_bindings, raw)
        for future in pending:
            future.result(timeout=10)
        check_tables(valid.result(timeout=10), expected, raw)
    unchanged()


def test_long_number_never_reaches_the_parser(oracle, monkeypatch):
    from aegis_core import team_provision_bindings as api

    parse, parsed = api.strict_json, []

    def observed(text):
        parsed.append(text)
        return parse(text)

    monkeypatch.setattr("aegis_core.team_provision_bindings.strict_json", observed)
    for digits in (129, model_select.MAX_INPUT_BYTES - 11):
        check_error(api, b'{"schema":' + b"9" * digits + b"}", None, INVALID)
    assert parsed == []
    raw = oracle[0].read_bytes()
    check_tables(api.shipped_bindings(raw), oracle[1](raw, None), raw)
    assert parsed == [raw.decode("utf-8")]


def test_unregistered_planned_row(oracle, capsys, caplog):
    from aegis_core import team_provision_bindings as api

    path, read = oracle
    raw = path.read_bytes()
    data = json.loads(raw)
    assert MARKER not in TEAM_HOSTS
    data["hosts"].append(dict(data["hosts"][0], host=MARKER, host_status="planned"))
    source = encode(data)
    expected = read(source, None)
    check_tables(api.shipped_bindings(source), expected, source)
    assert read(source, MARKER) == PLANNED
    check_error(api, source, MARKER, PLANNED)
    check_tables(api.shipped_bindings(source), expected, source)
    assert capsys.readouterr() == ("", "")
    assert not caplog.records
    assert path.read_bytes() == raw
    assert set(path.parent.rglob("*")) == {path, path.parent / "empty"}
