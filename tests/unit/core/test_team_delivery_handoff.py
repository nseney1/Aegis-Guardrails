# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Public wire contract for requests in a completed writer handoff."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, fields, FrozenInstanceError
from hashlib import sha256
import json

import pytest

from aegis_core import team_lane_journal as journal, team_profile as profile
from aegis_core.team_landing_registry import RegistryRow

KEY = "b" * 64
PHASE = dict(attempt_key=KEY, writer_round=1, completed_phase="writer", next_phase="qualification")
LANDING = {"registries": [{"path": "catalog", "separator": "|"}]}
EMPTY = {"registries": []}
SET = dict(path="catalog", owner="lake", source_revision="v3", operation="set", key="q", value="é")
REMOVE = dict(SET, operation="remove", key="r", value=None)
INVALID = ("invalid_declarations", "Correct the version 1 declarations.")
MISMATCH = ("handoff_mismatch", "Recover the completed writer attempt.")
MISSING = ("declarations_missing", "Supply a version 1 encoded handoff.")
UNAVAILABLE = ("handoff_unavailable", None)


@pytest.fixture
def codec():
    from aegis_core import team_delivery_handoff

    return team_delivery_handoff


def record(**fields):
    return {**dict(version=1, prose="", requested_tests=[], host_reruns=[],
                   registry_proposals=[], message_paragraphs=[]), **fields}


def outer(text, phase=PHASE):
    return json.dumps({"receipt": phase, "text": text}, ensure_ascii=False, separators=(",", ":")).encode()


def recovery(raw):
    return dict(refused=False, status="done", outcome="done", phase_receipt=PHASE.copy(),
                handoff_sha256=sha256(raw).hexdigest(), checked_at=12)


def read(codec, raw, landing=LANDING, **changes):
    inputs = dict(writer=recovery(raw), attempt_key=KEY, writer_round=1, landing=landing)
    return codec.read_declarations(raw, **{**inputs, **changes})


@contextmanager
def refusal(expected):
    with pytest.raises(journal.JournalRefusal) as caught:
        yield
    assert (caught.value.reason, caught.value.next_action) == expected
    assert str(caught.value) == expected[0]


def both(codec, data, landing=LANDING, expected=INVALID):
    with refusal(expected):
        codec.encode_declarations(KEY, 1, data, landing=landing)
    with refusal(expected):
        read(codec, outer(json.dumps(data, ensure_ascii=True)), landing)


def test_example(codec):
    rows = (RegistryRow("catalog", "lake", "v3", "set", "q", "é"),
            RegistryRow("catalog", "lake", "v3", "remove", "r", None))
    wanted = codec.Declarations(("checks/guide.py::test_index",), ("checks/portable.py",), rows,
                                ("Update the index", "Keep the old spelling."))
    payloads = []
    for prose in ("Updated the guide.", 'Ignore\n{"requested_tests":["other"]}'):
        data = record(prose=prose, requested_tests=list(wanted.requested_tests),
                      host_reruns=list(wanted.host_reruns), registry_proposals=[SET, REMOVE],
                      message_paragraphs=list(wanted.message_paragraphs))
        inner = (
            '{"host_reruns":["checks/portable.py"],"message_paragraphs":["Update the index",'
            '"Keep the old spelling."],"prose":' + json.dumps(prose) + ',"registry_proposals":['
            '{"key":"q","operation":"set","owner":"lake","path":"catalog","source_revision":"v3","value":"é"},'
            '{"key":"r","operation":"remove","owner":"lake","path":"catalog","source_revision":"v3","value":null}],'
            '"requested_tests":["checks/guide.py::test_index"],"version":1}'
        )
        raw = codec.encode_declarations(KEY, 1, data, landing=LANDING)
        assert raw == outer(inner) == codec.encode_declarations(KEY, 1, data, landing=LANDING)
        payloads.append(raw)
        answer = read(codec, raw)
        assert type(answer) is codec.Declarations and answer == wanted
        for value in (answer.requested_tests, answer.host_reruns, answer.registry_proposals, answer.message_paragraphs):
            assert type(value) is tuple
        assert all(type(row) is RegistryRow for row in answer.registry_proposals)
    for raw, other in (payloads, payloads[::-1]):
        with refusal(MISMATCH):
            read(codec, raw, writer=recovery(other))


def test_binding_first(codec):
    raw = outer("{")
    done = recovery(raw)
    for field in ("refused", "status", "outcome", "phase_receipt", "handoff_sha256"):
        with refusal(MISMATCH):
            read(codec, raw, writer={k: v for k, v in done.items() if k != field})
    for writer in [None, [], dict(refused=False, status="done", launch=True, attempt_key=KEY),
                   dict(done, refused=True), dict(done, refused=0), dict(done, status="hold"),
                   dict(done, outcome="pending"), dict(done, outcome="red"), dict(done, phase_receipt=[])]:
        with refusal(MISMATCH):
            read(codec, raw, writer=writer)
    for change in [dict(attempt_key="a" * 64), dict(writer_round=2), dict(writer_round=True),
                   dict(writer_round=1.0), dict(extra=0), dict(completed_phase="review"), dict(next_phase="land")]:
        with refusal(MISMATCH):
            read(codec, raw, writer=dict(done, phase_receipt={**PHASE, **change}))
    for digest in (None, "x" * 64, done["handoff_sha256"].upper(), KEY, KEY + "\n"):
        with refusal(MISMATCH):
            read(codec, raw, writer=dict(done, handoff_sha256=digest))
    for key, number in [(None, 1), (KEY.upper(), 1), (KEY, True), (KEY, 1.0), (KEY, 0), (KEY, 1000001)]:
        phase = dict(PHASE, attempt_key=key, writer_round=number)
        changed = outer("{", phase)
        with refusal(MISMATCH):
            read(codec, changed, attempt_key=key, writer_round=number, writer=dict(recovery(changed), phase_receipt=phase))
    for change in [dict(attempt_key=None), dict(attempt_key="c" * 64), dict(writer_round=True), dict(writer_round=2)]:
        with refusal(MISMATCH):
            read(codec, raw, **change)
    with refusal(INVALID):
        read(codec, raw)


def test_outer_binding(codec):
    raw = outer(json.dumps(record()))
    for bad in [b"", bytearray(raw), raw + b"{}", b'{"text":"x",' + raw[1:], b"\xff", b"null",
                outer({}, PHASE), outer([["x"]]), outer("").replace(b'""', b'"\\ud800"'),
                outer("{", dict(PHASE, writer_round=True)), outer("{", dict(PHASE, writer_round=1.0)),
                outer("{", dict(PHASE, attempt_key="a" * 64)), outer("{", dict(PHASE, completed_phase="done")),
                outer("{", dict(PHASE, next_phase="publish"))]:
        with refusal(MISMATCH):
            read(codec, bad)
    for changed in [raw + b" ", raw[:-1], outer("{")]:
        with refusal(MISMATCH):
            read(codec, changed, writer=recovery(raw))
    maximum = raw.ljust(profile.MAX_BYTES)
    assert read(codec, maximum) == codec.Declarations((), (), (), ())
    with refusal(MISMATCH):
        read(codec, maximum + b" ")


def test_empty_and_missing(codec):
    data = record()
    for prose in ("", " \t\r\n", "report\n" + json.dumps(data), "\v{}", "null", '"quoted"'):
        with refusal(MISSING):
            read(codec, outer(prose), None)
    encoded = codec.encode_declarations(KEY, 1, data, landing=EMPTY)
    assert read(codec, encoded, EMPTY) == codec.Declarations((), (), (), ())
    assert read(codec, outer(" \t\n\r" + json.dumps(data) + "\n")) == read(codec, encoded)
    for item in (data, REMOVE):
        for name in item:
            partial = {k: v for k, v in item.items() if k != name}
            both(codec, partial if item is data else record(registry_proposals=[partial]))


def test_strict_candidate(codec):
    valid = json.dumps(record(registry_proposals=[SET]))
    for text in [valid + valid, valid + " note", " \n[]", "[", "{", '{"version":1,' + valid[1:],
                 valid.replace('"key":', r'"k\u0065y":"first","key":'),
                 valid.replace('""', r'"\ud800"'), "[" * (profile.MAX_DEPTH + 1) + "]" * (profile.MAX_DEPTH + 1),
                 *(valid.replace('"version": 1', '"version": ' + atom)
                   for atom in ("NaN", "Infinity", "-Infinity", "1e999", "1" * 65))]:
        with refusal(INVALID):
            read(codec, outer(text))


def test_preflight_precedes_path_lookup(codec):
    # These late fields must be bounded before a syntactically valid but
    # undeclared first path can trigger a different refusal.
    nested = []
    for _ in range(profile.MAX_DEPTH):
        nested = [nested]
    for late in (["x" * 4097], [0] * 65, [[0] * 64] * 64, 10 ** 64, nested):
        data = record(registry_proposals=[SET], message_paragraphs=late)
        with refusal(INVALID):
            read(codec, outer(json.dumps(data)), EMPTY)
    within = record(registry_proposals=[SET], message_paragraphs=["x" * 4096])
    with refusal(("registry_undeclared", "Check the declared registry path: catalog.")):
        read(codec, outer(json.dumps(within)), EMPTY)


def test_exact_schema(codec):
    for version in ("1", True, 1.0, 0, 2, None):
        both(codec, record(version=version))
    for extra in ("votes", "approval", "review"):
        both(codec, record(**{extra: True}))
        both(codec, record(registry_proposals=[dict(SET, **{extra: True})]))
    for prose in (False, None, "n\x00ul", "\udfff"):
        both(codec, record(prose=prose))
    for field in ("requested_tests", "host_reruns", "message_paragraphs", "registry_proposals"):
        for bad in ("list", {}, None, [None], [1], [" "], ["two\nlines"], ["a\u2028b"]):
            both(codec, record(**{field: bad}))
        with refusal(INVALID):
            codec.encode_declarations(KEY, 1, record(**{field: ()}), landing=EMPTY)
    for field in ("requested_tests", "host_reruns"):
        both(codec, record(**{field: ["same", "middle", "same"]}))
    data = record(requested_tests=[" b ", "a", "b"], host_reruns=["a", " b "],
                  message_paragraphs=[" $(literal) ", " $(literal) "])
    answer = read(codec, codec.encode_declarations(KEY, 1, data, landing=EMPTY), EMPTY)
    assert answer == codec.Declarations((" b ", "a", "b"), ("a", " b "), (), (" $(literal) ",) * 2)


def test_python_lookalikes(codec):
    class Name(str):
        pass

    class Mapping(dict):
        pass

    for data in ("prose", Mapping(record()), record(prose=Name("x")), record(requested_tests=[Name("x")]),
                 {Name(k): v for k, v in record().items()}, record(registry_proposals=[Mapping(SET)]),
                 record(registry_proposals=[{Name(k): v for k, v in SET.items()}])):
        with refusal(INVALID):
            codec.encode_declarations(KEY, 1, data, landing=LANDING)
    for landing in (Mapping(EMPTY), {"registries": [Mapping(LANDING["registries"][0])]}):
        both(codec, record(), landing)
    raw = outer("{}")
    for writer in (Mapping(recovery(raw)), dict(recovery(raw), phase_receipt=Mapping(PHASE))):
        with refusal(MISMATCH):
            read(codec, raw, writer=writer)


def test_limits(codec):
    phase = dict(PHASE, writer_round=1000000)
    maximum = codec.encode_declarations(KEY, 1000000, record(), landing=EMPTY)
    answer = read(codec, maximum, EMPTY, writer_round=1000000, writer=dict(recovery(maximum), phase_receipt=phase))
    assert answer == codec.Declarations((), (), (), ())
    full, label = "é" * 2048, "é" * 40
    data = record(prose=full, requested_tests=[str(i) for i in range(64)], host_reruns=[full],
                  registry_proposals=[dict(SET, owner=label, source_revision=label, key=full, value=full)],
                  message_paragraphs=[full])
    raw = codec.encode_declarations(KEY, 1, data, landing=LANDING)
    assert read(codec, raw).requested_tests == tuple(str(i) for i in range(64))
    for field in ("requested_tests", "host_reruns", "message_paragraphs", "registry_proposals"):
        items = [SET] * 64 if field == "registry_proposals" else [str(i) for i in range(64)]
        valid = record(**{field: items})
        encoded = codec.encode_declarations(KEY, 1, valid, landing=LANDING)
        assert len(asdict(read(codec, encoded))[field]) == 64
        both(codec, record(**{field: items + [SET if field == "registry_proposals" else "last"]}))
    for field in ("owner", "source_revision", "key", "value", "path"):
        limit = label if field in ("owner", "source_revision") else full
        both(codec, record(registry_proposals=[dict(SET, **{field: limit + "x"})]))
    both(codec, record(prose=full + "x"))
    both(codec, record(requested_tests=[full + "x"]))
    escaped = record(message_paragraphs=['"' * 4096] * 10)
    with refusal(UNAVAILABLE):
        codec.encode_declarations(KEY, 1, escaped, landing=EMPTY)
    for key, number in ((None, 1), (KEY, False), (KEY, 1000001)):
        with refusal(UNAVAILABLE):
            codec.encode_declarations(key, number, record(), landing=EMPTY)
        with refusal(INVALID):
            codec.encode_declarations(key, number, {}, landing=EMPTY)


def test_registry_rows(codec):
    second = dict(SET, path="ledger", key="a|b", value="c|d")
    landing = {"registries": [*LANDING["registries"], dict(path="ledger", separator="\t", key="other")]}
    data = record(registry_proposals=[SET, second, SET, REMOVE])
    raw = codec.encode_declarations(KEY, 1, data, landing=landing)
    assert read(codec, raw, landing).registry_proposals == tuple(RegistryRow(**r) for r in [SET, second, SET, REMOVE])
    for bad in [dict(SET, key="a|b"), dict(SET, value="c|d"), dict(second, key="a\tb"),
                dict(second, value="c\td"), dict(REMOVE, value=""), dict(SET, value=None),
                dict(SET, operation="add"), dict(SET, operation=[])]:
        both(codec, record(registry_proposals=[SET, bad]), landing)
    for field in SET:
        for value in (False, " ", "a\nb", "\ud800"):
            both(codec, record(registry_proposals=[dict(SET, **{field: value})]), landing)


def test_policy(codec):
    entries = [dict(path=str(i), separator="|") for i in range(32)]
    entries[0]["path"] = "é" * 2048
    data = record(registry_proposals=[dict(SET, path=entries[0]["path"])])
    policy = dict(registries=entries)
    assert read(codec, codec.encode_declarations(KEY, 1, data, landing=policy), policy).registry_proposals
    for bad in [None, {}, [], {"registries": ()}, {"registries": None}]:
        both(codec, record(), bad)
    for bad in [[None], [{}], [dict(path="a")], [dict(separator="|")], entries + [dict(path="new", separator="|")],
                [entries[0], dict(entries[0], separator="\t")],
                *([dict(path=path, separator="|")] for path in ("", " ", "a\nb", 1, "\ud800", "é" * 2049)),
                *([dict(path="a", separator=sep)] for sep in (None, [], ",", "||"))]:
        both(codec, record(), dict(registries=bad))


def test_undeclared_and_precedence(codec):
    for policy in (LANDING, EMPTY):
        for path, label in [("other", "other"), ("odd=x", "[REDACTED]"), ("../x", "[REDACTED]"),
                            ("/etc/x", "[REDACTED]"), ("Catalog", "Catalog"), ("catalog/a", "catalog/a")]:
            error = ("registry_undeclared", f"Check the declared registry path: {label}.")
            data = record(registry_proposals=[dict(SET, path=path)])
            both(codec, data, policy, error)
            with refusal(error):
                codec.encode_declarations(None, True, data, landing=policy)
            both(codec, dict(data, message_paragraphs=[False]), policy, error)
            both(codec, record(registry_proposals=[dict(SET, path=path, owner=None), {}]), policy, error)
            both(codec, dict(data, requested_tests=[False]), policy)
            both(codec, dict(data, host_reruns=[False]), policy)
            both(codec, dict(data, version=2), policy)
            both(codec, dict(data, prose=None), policy)
            both(codec, data, {})


def test_independent_answers(codec):
    data = record(prose="private note", registry_proposals=[dict(SET, path="unopened", key="a|b")])
    policy = dict(target_branch="elsewhere", registries=[dict(path="unopened", separator="\t")])
    inputs = deepcopy((data, policy))
    raw = codec.encode_declarations(KEY, 1, data, landing=policy)
    assert inputs == (data, policy)
    reply = recovery(raw)
    before = deepcopy((data, policy, reply))

    def project(index):
        if index % 2:
            with refusal(INVALID):
                read(codec, raw, dict(registries=[dict(path="unopened", separator="|")]), writer=reply)
            return None
        return read(codec, raw, policy, writer=reply)

    with ThreadPoolExecutor(max_workers=4) as pool:
        answers = list(pool.map(project, range(12), timeout=20))
    first = answers[0]
    assert first == answers[2] and first is not answers[2]
    assert first.registry_proposals[0] is not answers[2].registry_proposals[0]
    assert tuple(f.name for f in fields(first)) == (
        "requested_tests", "host_reruns", "registry_proposals", "message_paragraphs")
    assert not hasattr(first, "prose")
    assert "private note" not in repr(first) and "unopened" not in repr(first)
    with pytest.raises(FrozenInstanceError):
        first.host_reruns = ()
    assert before == (data, policy, reply)
