"""Workspace display and fixed refusal envelopes never echo hostile diagnostics."""
import hashlib

import pytest

from aegis_core import redaction_patterns
from aegis_core import team_workspace_display as display
from tools import hierarchy_workspace_display as legacy


@pytest.mark.parametrize("raw", ["plain/path.py", "req-00000001", "bad\nvalue", "bad\x1b[31m",
                                  "password=hunter2", "ghp_" + "a" * 30, "x" * 100000,
                                  b"\xff", "\ud800"],
                         ids=["path", "request", "newline", "escape", "assignment", "token", "large",
                              "bytes", "surrogate"])
def test_raw_value_screening_preserves_legacy_decisions(raw):
    assert display.display(raw) == legacy._display(raw)


def test_named_dispatch_preserves_order_within_each_route_and_refuses_unhandled_families():
    family = redaction_patterns.CredentialFamily
    rows = (
        (family.TOKEN, "token-one", "hook", "text"),
        (family.ASSIGNMENT, "key=value", "hook", "text"),
        (family.BEARER, "bearer value", "hook", "text"),
        (family.URL_USERINFO, "user@host", "hook", "text"),
        (family.PROSE, "prose value", "hook", "text"),
        (family.PEM, "pem value", "hook", "text"),
    )
    routes = {
        "token": (family.TOKEN,),
        "assignment": (family.ASSIGNMENT,),
        "url": (family.URL_USERINFO,),
        "space": (family.PEM, family.BEARER, family.PROSE),
    }
    inserted = (family.TOKEN, "token-two", "hook", "text")
    rules = redaction_patterns._build_credential_rules((inserted, *reversed(rows)))
    assert [(kind, pattern.pattern) for kind, pattern, _, _ in rules] == [
        (kind, source) for kind, source, _, _ in (inserted, *reversed(rows))]
    groups = display._build_credential_dispatch(rules, routes)
    assert {name: tuple(pattern.pattern for pattern in patterns) for name, patterns in groups.items()} == {
        "token": ("token-two", "token-one"),
        "assignment": ("key=value",),
        "url": ("user@host",),
        "space": ("pem value", "prose value", "bearer value"),
    }
    with pytest.raises(ValueError, match="^unhandled_credential_family$"):
        display._build_credential_dispatch(rules, {**routes, "space": (family.PEM, family.PROSE)})
    with pytest.raises(ValueError, match="^duplicate_credential_handler$"):
        display._build_credential_dispatch(rules, {**routes, "space": (*routes["space"], family.TOKEN)})
    assert display._build_credential_dispatch(rules, routes) == groups


def test_raw_display_fingerprints_and_detector_decisions_match_standalone_oracle():
    token = "ghp_" + "a" * 20
    assignment = "x" * 33 + "token=SYNTHETIC"
    matched = (
        "leading" + token + "trailing", "leading" + assignment + "trailing",
        "https://user:SYNTHETIC@example.test", "leadingBearer\t" + "A" * 16,
        "leadingpassword\nis SYNTHETIC", "-----BEGIN " + "PRIVATE KEY-----\nSYNTHETIC",
        "Negotiate SYNTHETIC", "Basic SYNTHETIC", "Digest SYNTHETIC", "Token SYNTHETIC",
    )
    clean = ("src/**", "docs/ghp_short", "src/authorship:clean", "src/token:abc", "a" * 256)
    for raw in matched:
        assert display._credential_match(raw) is legacy._credential_match(raw) is True
    for raw in clean:
        assert display._credential_match(raw) is legacy._credential_match(raw) is False
        assert display.display(raw) == display.display(raw.encode("ascii")) == legacy._display(raw) == raw

    refused = (*matched, "src/token=abc", token.encode("ascii"), "a" * 257, "a" * 4096 + token,
               b"a" * 4096 + b"\xff", "a" * 4096 + "\ud800")
    for raw in refused:
        original = raw if isinstance(raw, bytes) else raw.encode("utf-8", "surrogatepass")
        expected = "<redacted len=%d sha256=%s>" % (len(raw), hashlib.sha256(original).hexdigest()[:12])
        assert display.display(raw) == legacy._display(raw) == expected


def test_fixed_refusal_ignores_untrusted_diagnostic():
    secret = "password=hunter2\n" + "x" * 10000
    @display.refusals
    def fail():
        raise ValueError(secret)
    with pytest.raises(display.WorkspaceRefusal) as error:
        fail()
    result = error.value.as_dict()
    assert result["reason"] == "invalid_record"
    assert result["code"] == 1
    assert result["next_action"]
    assert "hunter2" not in str(result)
    assert "\n" not in str(error.value)


def test_refusal_display_retains_next_action_and_screens_raw_fields():
    raw = "password=hunter2\n" + "x" * 10000
    result = display.display_refusal(display.WorkspaceRefusal("unsafe_path"),
                                     diagnostics={"path": raw, "error": raw})
    assert result["next_action"]
    assert result["reason"] == "unsafe_path"
    assert "hunter2" not in str(result)
    assert len(result["diagnostics"]["path"]) < 256


@pytest.mark.parametrize("raw", ["password=hunter2\n", "x" * 10000], ids=["controls", "oversized"])
def test_nonerror_refusal_response_screens_every_field_and_key(raw):
    """Accepted delta: unknown fields, keys and token-shaped ids are screened."""
    payload = {"reason": "initiative is paused", "arbitrary": raw,
               "initiative": "ghp_" + "a" * 30, raw: "value"}
    @legacy._display_response
    def old_response(value):
        return 3, value
    @display.display_response
    def response(value):
        return 3, value
    before = dict(payload)
    old_code, old_result = old_response(payload)
    code, result = response(payload)
    assert code == old_code == 3
    assert old_result["arbitrary"] == raw
    assert raw in old_result
    assert old_result["initiative"] == payload["initiative"]
    assert result["reason"] == "initiative is paused"
    assert "hunter2" not in str(result)
    assert "ghp_" + "a" * 30 not in str(result)
    assert raw not in result
    assert result["arbitrary"] == legacy._display(raw)
    assert payload == before
    clean = {"reason": "initiative is paused", "arbitrary": "ordinary/path", "initiative": "alpha"}
    assert response(clean) == old_response(clean) == (3, clean)


def credential_positions(depth):
    """Generate every branch and key position across each admitted container."""
    yield "password=hunter2"
    if depth:
        for child in credential_positions(depth - 1):
            yield {"ordinary": child}
            yield [child, "ordinary"]
            yield ["ordinary", child]
            yield (child, "ordinary")
            yield ("ordinary", child)
        yield {"password=hunter2": "ordinary"}


@pytest.mark.parametrize("payload", list(credential_positions(3)))
def test_generated_credential_positions_are_screened(payload):
    @display.display_response
    def response(value):
        return 3, value
    before = repr(payload)
    code, result = response(payload)
    assert code == 3
    assert "hunter2" not in repr(result)
    assert "redacted" in repr(result)
    assert repr(payload) == before
    assert response(("ordinary/path",)) == (3, ("ordinary/path",))


@pytest.mark.parametrize("oversized", ["requests", "kinds"])
def test_queue_report_bounds_before_projection_and_valid_retry(oversized):
    from aegis_core.team_mailbox_primitives import MAX_RECORDS
    requests = {str(index): {"kind": "other"} for index in range(MAX_RECORDS + 1)} if oversized == "requests" else {}
    kinds = ["writer"] * (MAX_RECORDS + 1) if oversized == "kinds" else ["writer"]
    with pytest.raises(display.WorkspaceRefusal) as error:
        display.queue_facts(requests, "2026-11-17T14:00:00Z", kinds=kinds)
    assert error.value.reason == "too_large" and error.value.code == 1 and error.value.next_action
    assert display.queue_facts({}, "2026-11-17T14:00:00Z", kinds=["writer"])["writer"]["queued"] == 0


def test_diagnostic_fingerprints_cover_the_complete_input():
    diagnostic = "reference parent changed while opening"
    for raw in (diagnostic, diagnostic + ": /tmp/SYNTHETIC\n", "unknown failure"):
        expected = "<redacted len=%d sha256=%s>" % (len(raw), hashlib.sha256(raw.encode()).hexdigest()[:12])
        assert display.display(raw) == expected
        assert legacy._display(raw) == expected
    assert display.display("src/ordinary.py") == "src/ordinary.py"


def test_render_report_validates_optional_queue_total():
    from aegis_core.team_mailbox_primitives import MAX_RECORDS
    capacity = {kind: {"used": 0, "limit": 1} for kind in ("writer", "heavy", "heavy-tests")}
    capacity["queue"] = [{}]
    data = {"capacity": capacity, "generated_at": "unsafe\nmarker", "initiatives": []}
    assert display.render_report(data).splitlines()[1].endswith("queued 1")
    for total in (True, "2", 2.0, -1, 0, 1, MAX_RECORDS + 1):
        capacity["queue_total"] = total
        with pytest.raises(display.WorkspaceRefusal) as error:
            display.render_report(data)
        assert str(error.value) == "workspace refused: invalid_record"
        assert error.value.as_dict() == {
            "status": "refused", "code": 1, "reason": "invalid_record",
            "next_action": "Reconcile the input and stored history against the workspace schema."}
        capacity["queue_total"] = MAX_RECORDS
        result = display.render_report(data)
        assert "marker" not in result and result.splitlines()[1].endswith("queued %d" % MAX_RECORDS)
    capacity["queue"] = []
    capacity["queue_total"] = True
    with pytest.raises(display.WorkspaceRefusal, match="^workspace refused: invalid_record$"):
        display.render_report(data)
